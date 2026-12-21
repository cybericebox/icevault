package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cybericebox/icevault/internal/agentapi"
	"github.com/cybericebox/icevault/internal/holder"
	"github.com/cybericebox/icevault/internal/render"
	"github.com/cybericebox/icevault/pkg/vault"
)

// The unlock window: "icevault unlock --env E --for 3h" unlocks the vault once and then stays running, holding the key of the vault in its own memory
// only, and answers a few narrow requests for the ONE environment E on a unix socket of the user (internal/holder). Commands that would unlock the vault
// for E (session run, set, status, view) ask the window first and use it without a prompt; without a window they ask as always.
//
// The window never hands out the key or the password. It opens the vault itself, for each request, and gives back only what the request needs for E:
// the files and settings of a session (and takes the write-back), or the output of set / status / view. Anything more than that is not served.

const (
	opSessionOpen = "session-open"
	opSessionSync = "session-sync"
	opSessionEnd  = "session-end"
	opRun         = "run"
	opSettings    = "settings"

	noWindowVar = "ICEVAULT_NO_WINDOW" // 1: never use an open window, ask as without one
	windowCall  = 15 * time.Minute     // a request waits for the vault to be read (key derivation), a write-back, other requests
)

// windowOps are the commands an open window runs on behalf of a client.
var windowOps = map[string]bool{cmdSet: true, cmdStatus: true, cmdView: true}

// holdID is the part of a socket name that tells the vault: the first characters of the Touch ID key (the hash of the vault's real path).
func holdID(vaultFile string) string { return touchIDKey(vaultFile)[:10] }

// ---------------------------------------------------------------- the client

// windowLink is an open window of one environment of this vault.
type windowLink struct{ dir, id, env string }

// windowFor finds the live window of env for the vault this command would open; nil when there is none (the command then asks as usual).
func (e *Env) windowFor(env string) *windowLink {
	if e.heldKey != nil || e.Getenv(noWindowVar) == "1" {
		return nil
	}
	path, err := vaultPath(e)
	if err != nil {
		return nil
	}
	dir := holder.Dir(e.Getenv)
	if dir == "" {
		return nil
	}
	id := holdID(path)
	in, err := holder.InfoOf(dir, id, env)
	if err != nil {
		if !errors.Is(err, holder.ErrNone) {
			fmt.Fprintf(e.Err, "icevault: an unlock window is not used: %v\n", err)
		}
		return nil
	}
	if in.Env != env || in.ID != id {
		return nil
	}
	return &windowLink{dir, id, env}
}

func (l *windowLink) call(op string, args any) (holder.Response, error) {
	req := holder.Request{Op: op}
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			return holder.Response{}, err
		}
		req.Args = b
	}
	return holder.Call(l.dir, l.id, l.env, req, windowCall)
}

// answer turns a refusing response into the error the command reports.
func windowError(resp holder.Response, err error) error {
	switch {
	case err != nil:
		return fail("the unlock window of this environment did not answer: %v", err)
	case !resp.OK:
		return fail("%s", resp.Msg)
	}
	return nil
}

type runArgs struct {
	Cmd  string   `json:"cmd"`
	Args []string `json:"args"`
}

type runResult struct {
	RC  int    `json:"rc"`
	Out string `json:"out"`
	Err string `json:"err"`
}

// runViaWindow runs set, status or view of an environment through its open window. ok is false when there is none (or the command is not one a
// window runs): the caller goes on and asks for the password.
func (e *Env) runViaWindow(cmd string, args []string) (rc int, ok bool) {
	if !windowOps[cmd] {
		return 0, false
	}
	v := flagVals(cmd, args)
	if v["env"] == "" || v["item"] != "" {
		return 0, false
	}
	link := e.windowFor(v["env"])
	if link == nil {
		return 0, false
	}
	resp, err := link.call(opRun, runArgs{cmd, args})
	if werr := windowError(resp, err); werr != nil {
		e.report(werr)
		return 1, true
	}
	var res runResult
	if json.Unmarshal(resp.Data, &res) != nil {
		e.report(fail("the unlock window answered something that is not understood"))
		return 1, true
	}
	fmt.Fprint(e.Out, res.Out)
	fmt.Fprint(e.Err, res.Err)
	return res.RC, true
}

type settingsArgs struct {
	All  bool   `json:"all"`
	Site string `json:"site"`
}

// settingsViaWindow answers settings from the open window(s) of this vault. --env E: the window of E. --all: every open window answers for its own
// environment only, and one line on stderr says so (no values). handled is false when no window applies: the caller unlocks as usual.
func settingsViaWindow(e *Env, all bool, env, site string) (payload any, handled bool, err error) {
	var links []*windowLink
	if all {
		links = e.windowsOfVault()
	} else if l := e.windowFor(env); l != nil {
		links = []*windowLink{l}
	}
	if len(links) == 0 {
		return nil, false, nil
	}
	merged := map[string]any{}
	var envs []string
	for _, l := range links {
		resp, cerr := l.call(opSettings, settingsArgs{all, site})
		if werr := windowError(resp, cerr); werr != nil {
			return nil, true, werr
		}
		var one any
		if json.Unmarshal(resp.Data, &one) != nil {
			return nil, true, fail("the unlock window answered something that is not understood")
		}
		if !all {
			return one, true, nil
		}
		if m, ok := one.(map[string]any); ok {
			for k, v := range m {
				merged[k] = v
			}
		}
		envs = append(envs, l.env)
	}
	sort.Strings(envs)
	fmt.Fprintf(e.Err, "icevault: settings --all: an unlock window is open, so only %s answered\n", "'"+strings.Join(envs, "', '")+"'")
	return merged, true, nil
}

// windowsOfVault is every live window of this vault.
func (e *Env) windowsOfVault() []*windowLink {
	if e.heldKey != nil || e.Getenv(noWindowVar) == "1" {
		return nil
	}
	path, err := vaultPath(e)
	if err != nil {
		return nil
	}
	dir := holder.Dir(e.Getenv)
	list, err := holder.List(dir)
	if err != nil {
		return nil
	}
	var out []*windowLink
	for _, en := range list {
		if !en.Stale && en.ID == holdID(path) {
			out = append(out, &windowLink{dir, en.ID, en.Env})
		}
	}
	return out
}

type sessionOpenArgs struct {
	Site     string `json:"site"`
	ReadOnly bool   `json:"read_only"`
}

type sessionSyncArgs struct {
	Site  string     `json:"site"`
	Files []treeFile `json:"files"`
}

type sessionSyncResult struct {
	Out     string   `json:"out"`
	Err     string   `json:"err"`
	Unknown []string `json:"unknown"`
}

// sessionViaWindow is "session run" with the vault side done by the window: it takes the rendered session, runs the command, and hands the tree back.
func sessionViaWindow(e *Env, link *windowLink, ec envCtx, site, base string, readOnly bool, child []string) error {
	resp, err := link.call(opSessionOpen, sessionOpenArgs{site, readOnly})
	if err := windowError(resp, err); err != nil {
		return err
	}
	var p sessionPayload
	if err := json.Unmarshal(resp.Data, &p); err != nil {
		return fail("the unlock window answered something that is not understood")
	}
	fmt.Fprint(e.Err, p.Warnings)
	load := func() (*sessionPayload, error) { return &p, nil }
	var s *session
	if readOnly {
		s, err = openReadOnlySessionWith(e, ec.name, p.Site, base, load)
	} else {
		s, err = openSessionWith(e, ec.name, p.Site, base, load)
	}
	if err != nil {
		if !readOnly {
			_, _ = link.call(opSessionEnd, sessionOpenArgs{Site: p.Site}) // the window need not wait for a run that never started
		}
		return err
	}
	rc := runChild(e, s, child)
	cerr := closeSessionWith(e, s, func(s *session) ([]string, error) { return windowSync(e, link, s) })
	if rc != 0 {
		return exitCode(rc)
	}
	return cerr
}

// windowSync hands the tree of a finished run to the window, which writes it into the vault.
func windowSync(e *Env, link *windowLink, s *session) ([]string, error) {
	var files []treeFile
	_ = filepath.WalkDir(s.Path, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() { // as privateRels: links are neither followed nor listed
			return nil
		}
		rel, rerr := filepath.Rel(s.Path, p)
		data, derr := os.ReadFile(p) // #nosec G304 -- the session's own tree
		st, serr := d.Info()
		if rerr == nil && derr == nil && serr == nil {
			files = append(files, treeFile{Rel: filepath.ToSlash(rel), Mode: uint32(st.Mode().Perm()), Data: data})
		}
		return nil
	})
	resp, err := link.call(opSessionSync, sessionSyncArgs{s.Site, files})
	for _, f := range files {
		wipe(f.Data)
	}
	if err := windowError(resp, err); err != nil {
		return nil, err
	}
	var res sessionSyncResult
	if json.Unmarshal(resp.Data, &res) != nil {
		return nil, fail("the unlock window answered something that is not understood")
	}
	fmt.Fprint(e.Out, res.Out)
	fmt.Fprint(e.Err, res.Err)
	return res.Unknown, nil
}

// ---------------------------------------------------------------- the window

type lease struct {
	pid  int
	site string
	sum  string // the vault file when the run began: a change since then is refused, as a save over a changed file is
}

type holdState struct {
	env, path, dir string
	base           *Env
	key            *vault.Key
	mu             sync.Mutex
	leases         []lease
}

// busy: a run of this window is still going (its process lives).
func (h *holdState) busy() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	live := h.leases[:0]
	for _, l := range h.leases {
		if processAlive(l.pid) {
			live = append(live, l)
		}
	}
	h.leases = live
	return len(live) > 0
}

func (h *holdState) takeLease(pid int, site string) (lease, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, l := range h.leases {
		if l.pid == pid && l.site == site {
			h.leases = append(h.leases[:i], h.leases[i+1:]...)
			return l, true
		}
	}
	return lease{}, false
}

// envFor is the environment the window runs a request in: the window's own, with its key, buffers for the output and no way to ask for anything.
func (h *holdState) envFor(out, errb *bytes.Buffer) *Env {
	c := *h.base
	c.desc, c.descErr = nil, nil // the project description is read again for every request, as a fresh command reads it: an edit of the file is seen at once
	c.Out, c.Err = out, errb
	c.heldKey = h.key
	c.Ask = func(string) ([]byte, error) { return nil, errExit{NeedsOwner} }
	c.AskConsole, c.Notify, c.TouchID, c.In = nil, nil, false, nil
	return &c
}

func refuseErr(err error) holder.Response {
	return holder.Refuse("refused", "%s", strings.TrimPrefix(err.Error(), "icevault: "))
}

func (h *holdState) handle(req holder.Request, peer agentapi.Peer) holder.Response {
	var out, errb bytes.Buffer
	e := h.envFor(&out, &errb)
	switch req.Op {
	case opSessionOpen:
		var a sessionOpenArgs
		if json.Unmarshal(req.Args, &a) != nil {
			return holder.Refuse(holder.RefusedBad, "the request is not understood")
		}
		return h.sessionOpen(e, &errb, a, peer)
	case opSessionEnd:
		var a sessionOpenArgs
		_ = json.Unmarshal(req.Args, &a)
		h.takeLease(peer.PID, a.Site)
		return holder.Done(nil)
	case opSessionSync:
		var a sessionSyncArgs
		if json.Unmarshal(req.Args, &a) != nil {
			return holder.Refuse(holder.RefusedBad, "the request is not understood")
		}
		return h.sessionSync(e, &out, &errb, a, peer)
	case opSettings:
		var a settingsArgs
		if json.Unmarshal(req.Args, &a) != nil {
			return holder.Refuse(holder.RefusedBad, "the request is not understood")
		}
		return h.settings(e, a)
	case opRun:
		var a runArgs
		if json.Unmarshal(req.Args, &a) != nil {
			return holder.Refuse(holder.RefusedBad, "the request is not understood")
		}
		return h.run(e, &out, &errb, a)
	}
	return holder.Refuse(holder.RefusedBad, "this window does not serve %q", req.Op)
}

func (h *holdState) sessionOpen(e *Env, errb *bytes.Buffer, a sessionOpenArgs, peer agentapi.Peer) holder.Response {
	ec, err := envContext(e, h.env)
	if err != nil {
		return refuseErr(err)
	}
	sum, _ := sha256File(h.path)
	o, err := openModel(e, false)
	if err != nil {
		return refuseErr(err)
	}
	defer o.close()
	if !render.Holds(o.snap, ec.name) {
		return refuseErr(fail("the vault holds nothing for '%s'", ec.name))
	}
	warnExpiredVault(e, o.v, ec.name)
	site, err := render.PickSite(o.snap, ec.name, a.Site)
	if err != nil {
		return refuseErr(fail("%v", err))
	}
	p, err := buildPayload(o, ec.name, site, true)
	if err != nil {
		return refuseErr(err)
	}
	p.Warnings = errb.String()
	if !a.ReadOnly {
		h.takeLease(peer.PID, site)
		h.mu.Lock()
		h.leases = append(h.leases, lease{peer.PID, site, sum})
		h.mu.Unlock()
	}
	return holder.Done(p)
}

func (h *holdState) sessionSync(e *Env, out, errb *bytes.Buffer, a sessionSyncArgs, peer agentapi.Peer) holder.Response {
	l, ok := h.takeLease(peer.PID, a.Site)
	if !ok {
		return refuseErr(fail("this window has no open run of '%s' for that process (the window was restarted?): `icevault recover --env %s` writes the tree into the vault", h.env, h.env))
	}
	if now, err := sha256File(h.path); err != nil || now != l.sum {
		return refuseErr(fail("the vault file changed while the run was going: nothing was written back"))
	}
	tmp, err := os.MkdirTemp(h.dir, "t-")
	if err != nil {
		return refuseErr(err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	for _, f := range a.Files {
		if !fs.ValidPath(f.Rel) || f.Rel == "." {
			return refuseErr(fail("a file of the tree has a path that is not allowed"))
		}
		if err := writeInto(filepath.Join(tmp, filepath.FromSlash(f.Rel)), os.FileMode(f.Mode)&0o700|0o600, f.Data); err != nil {
			return refuseErr(err)
		}
	}
	o, err := openModel(e, false)
	if err != nil {
		return refuseErr(err)
	}
	defer o.close()
	unknown, err := syncBack(e, o, &session{Env: h.env, Site: a.Site, Path: tmp})
	if err != nil {
		return refuseErr(err)
	}
	return holder.Done(sessionSyncResult{out.String(), errb.String(), unknown})
}

// settings answers the settings of the window's environment: its pair with an optional site, or, for --all, {env: settings} of this environment only.
func (h *holdState) settings(e *Env, a settingsArgs) holder.Response {
	o, err := openModel(e, true)
	if err != nil {
		return refuseErr(err)
	}
	defer o.close()
	if a.All {
		all, err := o.plat.AllSettings(o.snap)
		if err != nil {
			return refuseErr(fail("%v", err))
		}
		only := map[string]map[string]string{}
		if s, ok := all[h.env]; ok {
			only[h.env] = s
		}
		return holder.Done(only)
	}
	m, err := settingsOf(e, o, false, h.env, a.Site)
	if err != nil {
		return refuseErr(err)
	}
	return holder.Done(m)
}

// run runs set, status or view of the window's environment, after the window has read its arguments itself.
func (h *holdState) run(e *Env, out, errb *bytes.Buffer, a runArgs) holder.Response {
	if !windowOps[a.Cmd] {
		return holder.Refuse(holder.RefusedBad, "this window does not run %q", a.Cmd)
	}
	for _, x := range a.Args {
		if n := strings.TrimLeft(x, "-"); strings.HasPrefix(x, "-") && (n == "vault" || strings.HasPrefix(n, "vault=")) {
			return holder.Refuse("refused", "--vault is not accepted by an unlock window")
		}
	}
	var env, scope, item string
	switch a.Cmd {
	case cmdSet:
		if sa, err := parseSetArgs(e, a.Args); err == nil {
			env, scope = sa.env, sa.scope
		}
	default:
		var perr error
		env, _, perr = envFlags(a.Cmd, a.Args, e, func(fs *flag.FlagSet) {
			if a.Cmd == cmdView {
				fs.StringVar(&item, "item", "", "")
			}
		})
		_ = perr // a command line that does not parse is answered by the command itself, before any vault is read
	}
	errb.Reset()
	if env != "" && env != h.env {
		return holder.Refuse(holder.RefusedEnv, "this window is open for %s, not %s", h.env, env)
	}
	if scope == scopeShared {
		return holder.Refuse("refused", "--scope shared changes values that every environment uses: it is not done through a window")
	}
	if item != "" {
		return holder.Refuse("refused", "view --item is not served by a window")
	}
	rc := Run(append([]string{a.Cmd}, a.Args...), e)
	return holder.Done(runResult{rc, out.String(), errb.String()})
}

// ---------------------------------------------------------------- the commands

func cmdUnlock(args []string, e *Env) error {
	env, forD, idleD, err := checkUnlock(e, args)
	if err != nil {
		return err
	}
	if flagVals("unlock", args)["status"] == flagOn {
		return windowStatus(e)
	}
	path, _ := vaultPath(e)
	plat, err := loadProject(e)
	if err != nil {
		return err
	}
	v, err := unlock(path, e) // the one unlock of the window: Touch ID or the password
	if err != nil {
		return err
	}
	o, err := openModelOn(e, path, plat, v)
	if err != nil {
		return err
	}
	if !render.Holds(o.snap, env) {
		o.close()
		return fail("the vault holds nothing for '%s'", env)
	}
	noCoreDump()
	key := o.v.Key()
	o.close()
	defer key.Wipe()
	var logMu sync.Mutex
	cfg := windowConfig(e, path, key, env, forD, idleD, func(s string) {
		logMu.Lock()
		defer logMu.Unlock()
		fmt.Fprintf(e.Err, "%s  %s\n", e.Now().Format("15:04:05"), s)
	})
	stop := make(chan struct{})
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	go func() {
		select {
		case <-sig:
			close(stop)
		case <-stop:
		}
	}()
	fmt.Fprintf(e.Out, "unlock window open for '%s' until %s (it also ends after %s without a request). Any process of this user can use it for '%s' until then; icevault lock --env %s, Ctrl+C or the end of the time closes it.\n",
		env, e.Now().Add(forD).Format("15:04:05"), idleD, env, env)
	reason, err := holder.Serve(cfg, stop)
	if err != nil {
		return fail("%v", err)
	}
	fmt.Fprintf(e.Out, "unlock window for '%s' closed (%s)\n", env, reason)
	return nil
}

func windowStatus(e *Env) error {
	dir := holder.Dir(e.Getenv)
	list, err := holder.List(dir)
	if err != nil {
		return fail("%v", err)
	}
	n := 0
	for _, en := range list {
		if en.Stale {
			continue
		}
		n++
		in := en.Info
		idle := in.IdleAt.Local().Format("15:04:05")
		if in.Busy {
			idle = "held open by a run"
		}
		fmt.Fprintf(e.Out, "%s  vault %s  ends %s  idle end %s  (pid %d)\n", in.Env, in.Vault, in.Ends.Local().Format("15:04:05"), idle, in.PID)
	}
	if n == 0 {
		fmt.Fprintln(e.Out, "no unlock window is open")
	}
	return nil
}

func cmdLock(args []string, e *Env) error {
	var env string
	var all bool
	if _, err := parse("lock", args, e, 0, func(fs *flag.FlagSet) {
		fs.StringVar(&env, "env", "", "")
		fs.BoolVar(&all, "all", false, "")
	}); err != nil {
		return err
	}
	if env == "" && !all {
		return &parseErr{msg: "lock needs --env E or --all"}
	}
	if env != "" && all {
		return &parseErr{msg: "lock: give --env E or --all, not both"}
	}
	dir := holder.Dir(e.Getenv)
	list, err := holder.List(dir)
	if err != nil {
		return fail("%v", err)
	}
	id := ""
	if !all {
		path, err := vaultPath(e)
		if err != nil {
			return err
		}
		id = holdID(path)
	}
	n := 0
	for _, en := range list {
		if !all && (en.Env != env || en.ID != id) {
			continue
		}
		if en.Stale {
			_ = os.Remove(holder.SocketPath(dir, en.ID, en.Env))
			continue
		}
		resp, err := holder.Call(dir, en.ID, en.Env, holder.Request{Op: holder.OpLock}, 5*time.Second)
		if err != nil || !resp.OK {
			fmt.Fprintf(e.Err, "icevault: the window for '%s' did not take the lock\n", en.Env)
			continue
		}
		n++
		fmt.Fprintf(e.Out, "locked '%s'\n", en.Env)
	}
	if n == 0 {
		fmt.Fprintln(e.Out, "no unlock window is open")
	}
	return nil
}

// windowConfig is the window of env of the vault at path, served with key (the caller wipes it after Serve returns).
func windowConfig(e *Env, path string, key *vault.Key, env string, forD, idleD time.Duration, log func(string)) holder.Config {
	hold := &holdState{env: env, path: path, base: e, key: key}
	hold.dir = holder.Dir(e.Getenv)
	return holder.Config{Dir: hold.dir, ID: holdID(path), Env: env, Vault: filepath.Base(path), For: forD, Idle: idleD,
		Handle: hold.handle, Busy: hold.busy, Log: log}
}
