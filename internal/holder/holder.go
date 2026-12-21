// Package holder is the wire and the lifetime of a timed unlock window: a process that has unlocked the vault once serves a few narrow requests for ONE
// environment on a unix socket until its time is over. The package knows nothing about the vault: a request is an op name with JSON arguments, the
// handler (internal/cli) decides what an op does. No answer of this package carries a secret.
//
// The socket lives in a folder of the user's own (mode 0700); every connection is checked with the system's idea of the peer (LOCAL_PEERCRED /
// SO_PEERCRED) and a peer of another user is dropped before a byte is read.
package holder

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cybericebox/icevault/internal/agentapi"
)

const (
	// DirVar replaces the folder of the sockets (tests).
	DirVar = "ICEVAULT_HOLD_DIR"
	// MaxFor is the longest a window may stay open.
	MaxFor = 12 * time.Hour
	// MaxFrame is the largest request or answer line.
	MaxFrame = 128 << 20
	// maxSocketPath is what a unix socket path may be (104 bytes on macOS, with the terminating zero).
	maxSocketPath = 100

	// Ops the server answers itself.
	OpInfo = "info"
	OpLock = "lock"
)

// Refusal codes of a response.
const (
	RefusedPeer = "peer" // the connection is not of this user
	RefusedEnv  = "env"  // the request is for another environment than the window's
	RefusedBad  = "bad"  // a request that is not understood
)

// Request is one line the client sends.
type Request struct {
	Op   string          `json:"op"`
	Env  string          `json:"env"`
	Args json.RawMessage `json:"args,omitempty"`
}

// Response is the one line the server answers.
type Response struct {
	OK   bool            `json:"ok"`
	Code string          `json:"code,omitempty"`
	Msg  string          `json:"msg,omitempty"`
	Data json.RawMessage `json:"data,omitempty"`
}

// Refuse is a refusing response.
func Refuse(code, format string, a ...any) Response {
	return Response{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// Done is an answer with data (nil: none).
func Done(data any) Response {
	r := Response{OK: true}
	if data != nil {
		r.Data, _ = json.Marshal(data)
	}
	return r
}

// Info is what a window says about itself: names and times only.
type Info struct {
	Env     string    `json:"env"`
	ID      string    `json:"id"`
	Vault   string    `json:"vault"` // the file name of the vault, no folder
	PID     int       `json:"pid"`
	Started time.Time `json:"started"`
	Ends    time.Time `json:"ends"`
	// IdleAt is when the window ends for lack of requests (zero while a run holds it open).
	IdleAt time.Time `json:"idle_at"`
	Busy   bool      `json:"busy"`
}

// Dir is the folder of the sockets: ICEVAULT_HOLD_DIR, else the user's runtime folder (XDG_RUNTIME_DIR), else a folder of the user's cache. "" when
// none is known.
func Dir(getenv func(string) string) string {
	if d := getenv(DirVar); d != "" {
		return d
	}
	if d := getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "icevault")
	}
	c, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(c, "cybericebox", "hold")
}

// SocketPath is the socket of the window of env for the vault id.
func SocketPath(dir, id, env string) string { return filepath.Join(dir, id+"."+env+".sock") }

// ErrNone is what a client gets when no window listens.
var ErrNone = errors.New("no unlock window is open")

// Call asks the window of env for the vault id one thing. ErrNone: no socket, nothing listens (a stale socket is no window). Another error: the
// folder is not safe, or the connection broke.
func Call(dir, id, env string, req Request, timeout time.Duration) (Response, error) {
	var resp Response
	if err := agentapi.CheckDir(dir); err != nil {
		if os.IsNotExist(err) {
			return resp, ErrNone
		}
		return resp, err
	}
	path := SocketPath(dir, id, env)
	if err := agentapi.CheckSocketFile(path); err != nil {
		if os.IsNotExist(err) {
			return resp, ErrNone
		}
		return resp, err
	}
	conn, err := net.DialTimeout("unix", path, timeout)
	if err != nil {
		return resp, ErrNone
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req.Env = env
	line, err := json.Marshal(req)
	if err != nil {
		return resp, err
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return resp, err
	}
	data, err := bufio.NewReaderSize(io.LimitReader(conn, MaxFrame), 1<<16).ReadBytes('\n')
	if err != nil && len(data) == 0 {
		return resp, errors.New("the unlock window did not answer")
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return resp, errors.New("the unlock window answered something that is not JSON")
	}
	return resp, nil
}

// InfoOf asks a window about itself.
func InfoOf(dir, id, env string) (Info, error) {
	var in Info
	resp, err := Call(dir, id, env, Request{Op: OpInfo}, 3*time.Second)
	if err != nil {
		return in, err
	}
	if !resp.OK {
		return in, errors.New(resp.Msg)
	}
	if err := json.Unmarshal(resp.Data, &in); err != nil {
		return in, err
	}
	return in, nil
}

// Entry is a socket in the folder: its window's info, or Stale when nothing listens on it.
type Entry struct {
	ID, Env string
	Info    Info
	Stale   bool
}

// List looks at every socket of the folder.
func List(dir string) ([]Entry, error) {
	if err := agentapi.CheckDir(dir); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, en := range ents {
		name, ok := strings.CutSuffix(en.Name(), ".sock")
		if !ok {
			continue
		}
		id, env, ok := strings.Cut(name, ".")
		if !ok {
			continue
		}
		e := Entry{ID: id, Env: env}
		in, err := InfoOf(dir, id, env)
		if err != nil {
			e.Stale = true
		} else {
			e.Info = in
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Env+out[i].ID < out[j].Env+out[j].ID })
	return out, nil
}

// Config is one window.
type Config struct {
	Dir, ID, Env, Vault string
	For, Idle           time.Duration
	// Tick is how often the deadlines are looked at (default 500 ms).
	Tick time.Duration
	// Handle answers every op the server does not answer itself. It runs one at a time.
	Handle func(req Request, peer agentapi.Peer) Response
	// Busy says that a run holds the window open: the idle limit does not run meanwhile (the hard end does).
	Busy func() bool
	// Log gets one line per request (op and environment only, never an argument or a value).
	Log func(string)
	Now func() time.Time
	// Peer reads the user of a connection (default agentapi.PeerOf; tests replace it).
	Peer func(net.Conn) (agentapi.Peer, error)
	// Ready, when set, is called once the window listens (a caller that serves it in the background waits for it).
	Ready func()
}

// Serve listens until the time is over, the idle limit passes, a client asks for the lock, or stop is closed. It returns why it ended.
func Serve(cfg Config, stop <-chan struct{}) (string, error) {
	if cfg.For <= 0 || cfg.For > MaxFor {
		return "", fmt.Errorf("the window is open for more than 0 and at most %s", MaxFor)
	}
	if cfg.Idle <= 0 || cfg.Idle > cfg.For {
		cfg.Idle = cfg.For
	}
	if cfg.Tick == 0 {
		cfg.Tick = 500 * time.Millisecond
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Peer == nil {
		cfg.Peer = agentapi.PeerOf
	}
	if cfg.Log == nil {
		cfg.Log = func(string) {}
	}
	if cfg.Busy == nil {
		cfg.Busy = func() bool { return false }
	}
	path := SocketPath(cfg.Dir, cfg.ID, cfg.Env)
	if len(path) > maxSocketPath {
		return "", fmt.Errorf("the socket path is too long for the system (%d characters): set %s to a shorter folder", len(path), DirVar)
	}
	if err := agentapi.MakeDir(cfg.Dir); err != nil {
		return "", err
	}
	if in, err := InfoOf(cfg.Dir, cfg.ID, cfg.Env); err == nil {
		return "", fmt.Errorf("a window for %s is already open (until %s)", cfg.Env, in.Ends.Local().Format("15:04:05"))
	}
	_ = os.Remove(path) // a stale socket of a window that is gone
	ln, err := agentapi.Listen(path)
	if err != nil {
		return "", err
	}
	if err := agentapi.CheckSocketFile(path); err != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		return "", err
	}
	if cfg.Ready != nil {
		cfg.Ready()
	}
	start := cfg.Now()
	ends := start.Add(cfg.For)
	var mu sync.Mutex
	last := start
	info := func() Info {
		mu.Lock()
		defer mu.Unlock()
		in := Info{Env: cfg.Env, ID: cfg.ID, Vault: cfg.Vault, PID: os.Getpid(), Started: start, Ends: ends, Busy: cfg.Busy()}
		if !in.Busy {
			in.IdleAt = last.Add(cfg.Idle)
			if in.IdleAt.After(ends) {
				in.IdleAt = ends
			}
		}
		return in
	}
	lockCh := make(chan struct{}, 1)
	var wg sync.WaitGroup
	var work sync.Mutex // one op at a time
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { _ = conn.Close() }()
				serveConn(conn, cfg, info, &work, func() { mu.Lock(); last = cfg.Now(); mu.Unlock() }, lockCh)
			}()
		}
	}()
	reason := ""
	tick := time.NewTicker(cfg.Tick)
	defer tick.Stop()
loop:
	for {
		select {
		case <-stop:
			reason = "stopped"
			break loop
		case <-lockCh:
			reason = "locked"
			break loop
		case <-tick.C:
			now := cfg.Now()
			mu.Lock()
			idleEnd := last.Add(cfg.Idle)
			mu.Unlock()
			switch {
			case !now.Before(ends):
				reason = "time is over"
				break loop
			case !cfg.Busy() && !now.Before(idleEnd):
				reason = "idle limit"
				break loop
			}
		}
	}
	_ = ln.Close()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
	}
	_ = os.Remove(path)
	return reason, nil
}

func serveConn(conn net.Conn, cfg Config, info func() Info, work *sync.Mutex, touch func(), lockCh chan<- struct{}) {
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	reply := func(r Response) {
		b, _ := json.Marshal(r)
		_, _ = conn.Write(append(b, '\n'))
	}
	peer, err := cfg.Peer(conn)
	if err != nil || !peer.SameUser() {
		reply(Refuse(RefusedPeer, "the connection is not of the user who opened the window"))
		return
	}
	data, err := bufio.NewReaderSize(io.LimitReader(conn, MaxFrame), 1<<16).ReadBytes('\n')
	if err != nil && len(data) == 0 {
		return
	}
	var req Request
	if json.Unmarshal(data, &req) != nil || req.Op == "" {
		reply(Refuse(RefusedBad, "the request is not understood"))
		return
	}
	if req.Env != cfg.Env {
		reply(Refuse(RefusedEnv, "this window is open for another environment"))
		return
	}
	switch req.Op {
	case OpInfo:
		reply(Done(info()))
		return
	case OpLock:
		cfg.Log("lock " + cfg.Env)
		reply(Done(nil))
		select {
		case lockCh <- struct{}{}:
		default:
		}
		return
	}
	_ = conn.SetDeadline(time.Time{}) // an op may take a while (the key derivation, a write-back)
	work.Lock()
	defer work.Unlock()
	cfg.Log(req.Op + " " + cfg.Env)
	resp := cfg.Handle(req, peer)
	touch()
	reply(resp)
}
