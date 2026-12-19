//go:build !windows

package holder

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybericebox/icevault/internal/agentapi"
)

// shortDir is a folder with a short path: a unix socket path is limited to about 100 bytes.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "ih")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return filepath.Join(d, "h")
}

type started struct {
	cfg    Config
	stop   chan struct{}
	result chan string
}

func start(t *testing.T, cfg Config) *started {
	t.Helper()
	if cfg.Dir == "" {
		cfg.Dir = shortDir(t)
	}
	if cfg.ID == "" {
		cfg.ID = "abc"
	}
	if cfg.Env == "" {
		cfg.Env = "staging"
	}
	if cfg.For == 0 {
		cfg.For = time.Minute
	}
	cfg.Tick = 20 * time.Millisecond
	if cfg.Handle == nil {
		cfg.Handle = func(r Request, _ agentapi.Peer) Response { return Done(map[string]string{"echo": r.Op}) }
	}
	s := &started{cfg: cfg, stop: make(chan struct{}), result: make(chan string, 1)}
	go func() {
		why, err := Serve(cfg, s.stop)
		if err != nil {
			why = "error: " + err.Error()
		}
		s.result <- why
	}()
	for i := 0; i < 200; i++ {
		if st, err := os.Lstat(SocketPath(cfg.Dir, cfg.ID, cfg.Env)); err == nil && st.Mode()&os.ModeSocket != 0 {
			return s
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the window did not start")
	return nil
}

func (s *started) wait(t *testing.T, d time.Duration) string {
	t.Helper()
	select {
	case why := <-s.result:
		return why
	case <-time.After(d):
		t.Fatal("the window did not end")
	}
	return ""
}

func TestStartInfoStop(t *testing.T) {
	s := start(t, Config{Vault: "v.kdbx"})
	in, err := InfoOf(s.cfg.Dir, "abc", "staging")
	if err != nil || in.Env != "staging" || in.Vault != "v.kdbx" || in.PID != os.Getpid() || !in.Ends.After(time.Now()) {
		t.Fatalf("%+v %v", in, err)
	}
	st, _ := os.Stat(s.cfg.Dir)
	if st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", st.Mode())
	}
	st, _ = os.Stat(SocketPath(s.cfg.Dir, "abc", "staging"))
	if st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("socket mode %v", st.Mode())
	}
	close(s.stop)
	if why := s.wait(t, 3*time.Second); why != "stopped" {
		t.Fatal(why)
	}
	if _, err := os.Lstat(SocketPath(s.cfg.Dir, "abc", "staging")); err == nil {
		t.Fatal("the socket stays")
	}
	if _, err := InfoOf(s.cfg.Dir, "abc", "staging"); err != ErrNone {
		t.Fatalf("after the end: %v", err)
	}
}

func TestHardEndAndIdleEnd(t *testing.T) {
	s := start(t, Config{For: 300 * time.Millisecond, Idle: time.Hour})
	if why := s.wait(t, 3*time.Second); why != "time is over" {
		t.Fatal(why)
	}
	s = start(t, Config{For: time.Minute, Idle: 200 * time.Millisecond})
	if why := s.wait(t, 3*time.Second); why != "idle limit" {
		t.Fatal(why)
	}
}

func TestRequestsKeepTheWindowFromIdling(t *testing.T) {
	s := start(t, Config{For: time.Minute, Idle: 400 * time.Millisecond})
	for i := 0; i < 5; i++ {
		time.Sleep(150 * time.Millisecond)
		if r, err := Call(s.cfg.Dir, "abc", "staging", Request{Op: "work"}, 3*time.Second); err != nil || !r.OK {
			t.Fatalf("%v %+v", err, r)
		}
	}
	close(s.stop)
	if why := s.wait(t, 3*time.Second); why != "stopped" {
		t.Fatal(why) // 750 ms with a 400 ms limit: it would have idled out without the requests
	}
}

func TestABusyRunSuspendsTheIdleLimitButNotTheHardEnd(t *testing.T) {
	flag := true
	s := start(t, Config{For: 800 * time.Millisecond, Idle: 150 * time.Millisecond, Busy: func() bool { return flag }})
	time.Sleep(400 * time.Millisecond)
	in, err := InfoOf(s.cfg.Dir, "abc", "staging")
	if err != nil || !in.Busy || !in.IdleAt.IsZero() {
		t.Fatalf("%+v %v", in, err)
	}
	if why := s.wait(t, 3*time.Second); why != "time is over" {
		t.Fatal(why)
	}
}

func TestLockEndsTheWindow(t *testing.T) {
	s := start(t, Config{})
	if r, err := Call(s.cfg.Dir, "abc", "staging", Request{Op: OpLock}, 3*time.Second); err != nil || !r.OK {
		t.Fatalf("%v %+v", err, r)
	}
	if why := s.wait(t, 3*time.Second); why != "locked" {
		t.Fatal(why)
	}
}

func TestAnotherUserIsDroppedBeforeTheRequestIsRead(t *testing.T) {
	handled := false
	s := start(t, Config{
		Peer:   func(net.Conn) (agentapi.Peer, error) { return agentapi.Peer{UID: os.Getuid() + 1}, nil },
		Handle: func(Request, agentapi.Peer) Response { handled = true; return Done(nil) },
	})
	r, err := Call(s.cfg.Dir, "abc", "staging", Request{Op: "work"}, 3*time.Second)
	if err != nil || r.OK || r.Code != RefusedPeer {
		t.Fatalf("%v %+v", err, r)
	}
	if r, _ = Call(s.cfg.Dir, "abc", "staging", Request{Op: OpInfo}, 3*time.Second); r.OK {
		t.Fatal("info answered a stranger")
	}
	if handled {
		t.Fatal("the handler ran for another user")
	}
	if _, err := InfoOf(s.cfg.Dir, "abc", "staging"); err == nil {
		t.Fatal("info works for a stranger")
	}
	close(s.stop)
}

func TestAnotherEnvironmentIsRefused(t *testing.T) {
	handled := false
	s := start(t, Config{Handle: func(Request, agentapi.Peer) Response { handled = true; return Done(nil) }})
	// the client always names the environment of the socket it dials, so ask the socket of staging by hand with another name in the request
	conn, err := net.Dial("unix", SocketPath(s.cfg.Dir, "abc", "staging"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("{\"op\":\"work\",\"env\":\"qa\"}\n"))
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	if !strings.Contains(string(buf[:n]), RefusedEnv) || handled {
		t.Fatalf("%s handled=%v", buf[:n], handled)
	}
	close(s.stop)
}

func TestSecondWindowAndStaleSocket(t *testing.T) {
	s := start(t, Config{})
	_, err := Serve(Config{Dir: s.cfg.Dir, ID: "abc", Env: "staging", For: time.Minute, Handle: s.cfg.Handle}, make(chan struct{}))
	if err == nil || !strings.Contains(err.Error(), "already open") {
		t.Fatalf("%v", err)
	}
	close(s.stop)
	s.wait(t, 3*time.Second)
	// a socket file left by a window that was killed
	path := SocketPath(s.cfg.Dir, "abc", "staging")
	old, err := agentapi.Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	old.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = old.Close()
	es, err := List(s.cfg.Dir)
	if err != nil || len(es) != 1 || !es[0].Stale {
		t.Fatalf("%+v %v", es, err)
	}
	s2 := start(t, Config{Dir: s.cfg.Dir})
	close(s2.stop)
}

func TestAnOpenFolderIsRefused(t *testing.T) {
	dir := shortDir(t)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Serve(Config{Dir: dir, ID: "abc", Env: "staging", For: time.Minute, Handle: func(Request, agentapi.Peer) Response { return Done(nil) }}, make(chan struct{})); err == nil {
		t.Fatal("a folder others can enter was accepted")
	}
	if _, err := Call(dir, "abc", "staging", Request{Op: OpInfo}, time.Second); err == nil || err == ErrNone {
		t.Fatalf("the client trusted it: %v", err)
	}
}

func TestLimits(t *testing.T) {
	d := shortDir(t)
	if _, err := Serve(Config{Dir: d, ID: "a", Env: "e", For: MaxFor + time.Second}, nil); err == nil {
		t.Fatal("more than the cap")
	}
	if _, err := Serve(Config{Dir: strings.Repeat("x", 120), ID: "a", Env: "e", For: time.Minute}, nil); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("%v", err)
	}
}
