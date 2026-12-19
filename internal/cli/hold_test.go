//go:build !windows

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cybericebox/icevault/internal/holder"
)

// The timed unlock window on the example project: throwaway vaults only, the window runs in the test process.

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type openWindow struct {
	out, err *lockedBuf
	done     chan struct{}
	rc       int
}

// openWindowFor starts "unlock --env env" in a goroutine (it asks for the password once, from the harness) and waits until the socket is there.
func openWindowFor(t *testing.T, h *harness, env string, extra ...string) *openWindow {
	t.Helper()
	d, err := os.MkdirTemp("", "ih")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	h.env[holder.DirVar] = filepath.Join(d, "h")
	w := &openWindow{out: &lockedBuf{}, err: &lockedBuf{}, done: make(chan struct{})}
	e := h.newEnv()
	e.Out, e.Err = w.out, w.err
	args := append([]string{"unlock", "--env", env, "--for", "1m"}, extra...)
	go func() { w.rc = Run(args, e); close(w.done) }()
	path := holder.SocketPath(h.env[holder.DirVar], holdID(h.env["ICEVAULT_VAULT"]), env)
	for i := 0; i < 600; i++ {
		if _, err := holder.InfoOf(h.env[holder.DirVar], holdID(h.env["ICEVAULT_VAULT"]), env); err == nil {
			t.Cleanup(func() { w.close(t, h, env) })
			return w
		}
		select {
		case <-w.done:
			t.Fatalf("the window ended: rc=%d %s %s", w.rc, w.out.String(), w.err.String())
		default:
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no window at %s: %s %s", path, w.out.String(), w.err.String())
	return nil
}

func (w *openWindow) close(t *testing.T, h *harness, env string) {
	_, _ = holder.Call(h.env[holder.DirVar], holdID(h.env["ICEVAULT_VAULT"]), env, holder.Request{Op: holder.OpLock}, 3*time.Second)
	select {
	case <-w.done:
	case <-time.After(10 * time.Second):
		t.Error("the window did not close")
	}
}

func TestWindowSessionRunNeedsNoPromptAndWritesBack(t *testing.T) {
	h := goldenHarness(t)
	h.pw = []string{pw}
	h.asked = 0
	w := openWindowFor(t, h, "staging")
	if h.asked != 1 {
		t.Fatalf("the window asked %d times", h.asked)
	}
	base := filepath.Join(h.dir, "tmp")
	_ = os.Mkdir(base, 0o700)
	h.pw = nil // any prompt now is a failure
	h.asked = 0
	script := `test "$LUMEN_STAGE" = staging && test -f "$LUMEN_FILES/services/portal.env" && sed -i.bak 's/^BUILD_REF=.*/BUILD_REF=made-in-the-window/' "$LUMEN_FILES/targets/compose.env" && rm "$LUMEN_FILES/targets/compose.env.bak"`
	if rc := h.run("session", "run", "--env", "staging", "--base", base, "--", "sh", "-c", script); rc != 0 {
		t.Fatalf("rc=%d %s %s", rc, h.out.String(), h.errb.String())
	}
	if h.asked != 0 {
		t.Fatalf("a prompt came up %d times", h.asked)
	}
	if !strings.Contains(h.out.String(), "written back after the run") {
		t.Fatalf("no write-back: %s", h.out.String())
	}
	if ents, _ := os.ReadDir(base); len(ents) != 0 {
		t.Fatalf("the base is not clean: %v", ents)
	}
	// the change is in the vault (read with the password, without the window)
	h.pw = []string{pw}
	h.env[noWindowVar] = "1"
	to := filepath.Join(h.dir, "after")
	if rc := h.run("export", "--env", "staging", "--to", to); rc != 0 {
		t.Fatal(h.errb.String())
	}
	if b, _ := os.ReadFile(filepath.Join(to, "targets", "compose.env")); !strings.Contains(string(b), "BUILD_REF=made-in-the-window") {
		t.Fatalf("not written back:\n%s", b)
	}
	if !strings.Contains(w.err.String(), "session-open staging") || !strings.Contains(w.err.String(), "session-sync staging") {
		t.Fatalf("the window did not log its requests: %s", w.err.String())
	}
	if strings.Contains(w.err.String()+w.out.String(), "made-in-the-window") || strings.Contains(w.err.String()+w.out.String(), pw) {
		t.Fatal("a value in the window's output")
	}
}

func TestWindowReadOnlySessionAndModelCommands(t *testing.T) {
	h := goldenHarness(t)
	h.pw = []string{pw}
	openWindowFor(t, h, "staging")
	h.pw = nil
	h.asked = 0
	base := filepath.Join(h.dir, "tmp")
	_ = os.Mkdir(base, 0o700)
	if rc := h.run("session", "run", "--read-only", "--env", "staging", "--base", base, "--", "sh", "-c", `test "$LUMEN_STAGE" = staging && test -f "$LUMEN_FILES/services/portal.env"`); rc != 0 {
		t.Fatalf("rc=%d %s", rc, h.errb.String())
	}
	if rc := h.run("status", "--env", "staging"); rc != 0 || h.out.Len() == 0 {
		t.Fatalf("status rc=%d %s", rc, h.errb.String())
	}
	if rc := h.run("view", "--env", "staging"); rc != 0 || !strings.Contains(h.out.String(), "staging") {
		t.Fatalf("view rc=%d %s %s", rc, h.out.String(), h.errb.String())
	}
	if rc := h.run("set", "--env", "staging", "LISTEN_PORT=9191"); rc != 0 || !strings.Contains(h.out.String(), "LISTEN_PORT") {
		t.Fatalf("set rc=%d %s %s", rc, h.out.String(), h.errb.String())
	}
	if h.asked != 0 {
		t.Fatalf("a prompt came up %d times", h.asked)
	}
	h.pw = []string{pw}
	h.env[noWindowVar] = "1"
	if v, _ := valueIn(t, h, "staging", "LISTEN_PORT"); v != "9191" {
		t.Fatalf("LISTEN_PORT=%q", v)
	}
}

func TestWindowIsOnlyForItsEnvironment(t *testing.T) {
	h := goldenHarness(t)
	h.pw = []string{pw}
	openWindowFor(t, h, "staging")
	h.pw = nil
	h.asked = 0
	// prod has no window: the command falls back to the prompt, which has no password here
	if rc := h.run("status", "--env", "prod"); rc != 1 || !strings.Contains(h.errb.String(), NeedsOwner) {
		t.Fatalf("rc=%d %s", rc, h.errb.String())
	}
	if h.asked != 1 {
		t.Fatalf("asked %d", h.asked)
	}
	// a client cannot talk the window of staging into another environment
	dir, id := h.env[holder.DirVar], holdID(h.env["ICEVAULT_VAULT"])
	link := &windowLink{dir, id, "staging"}
	for name, a := range map[string]runArgs{
		"other env":    {cmdStatus, []string{"--env", "prod"}},
		"shared scope": {cmdSet, []string{"--env", "staging", "--scope", "shared", "A=1"}},
		"other vault":  {cmdStatus, []string{"--env", "staging", "--vault", filepath.Join(h.dir, "x.kdbx")}},
		"view item":    {cmdView, []string{"--env", "staging", "--item", "providers/aws"}},
		"not served":   {"export", []string{"--env", "staging", "--to", filepath.Join(h.dir, "o")}},
	} {
		resp, err := link.call(opRun, a)
		if err != nil || resp.OK {
			t.Errorf("%s: served: %v %+v", name, err, resp)
		}
	}
	if _, err := os.Stat(filepath.Join(h.dir, "o")); err == nil {
		t.Error("export wrote files")
	}
	if resp, _ := link.call("export-all", nil); resp.OK {
		t.Error("an unknown op was served")
	}
	// the window of staging refuses a request that names prod
	if resp, err := holder.Call(dir, id, "staging", holder.Request{Op: opRun, Env: "prod"}, 3*time.Second); err != nil || resp.OK {
		t.Errorf("%v %+v", err, resp)
	}
	// nothing was changed by the refused ones
	if v, _ := valueIn(t, h, "staging", "LISTEN_PORT"); v == "" {
		t.Error("LISTEN_PORT lost")
	}
}

func TestWindowFallsBackWhenThereIsNone(t *testing.T) {
	h := goldenHarness(t)
	d, _ := os.MkdirTemp("", "ih")
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	h.env[holder.DirVar] = filepath.Join(d, "h")
	h.pw = []string{pw}
	h.asked = 0
	if rc := h.run("status", "--env", "staging"); rc != 0 || h.asked != 1 {
		t.Fatalf("rc=%d asked=%d %s", rc, h.asked, h.errb.String())
	}
}

func TestWindowRefusesProductionBeforeThePassword(t *testing.T) {
	h := goldenHarness(t)
	h.asked = 0
	for _, env := range []string{"prod"} {
		if rc := h.run("unlock", "--env", env); rc != 1 || !strings.Contains(h.errb.String(), "marks it as production") {
			t.Fatalf("%s: rc=%d %s", env, rc, h.errb.String())
		}
	}
	if h.asked != 0 {
		t.Fatal("the password was asked before the refusal")
	}
}

func TestWindowProjectListDecides(t *testing.T) {
	h := goldenHarness(t)
	f := filepath.Join(h.root, "icevault-project.yaml")
	b, _ := os.ReadFile(f)
	s := strings.Replace(string(b), "format: 2", "format: 4", 1) + "unlock-window:\n  forbidden: [staging]\n"
	if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	h.asked = 0
	if rc := h.run("unlock", "--env", "staging"); rc != 1 || !strings.Contains(h.errb.String(), "marks it as production") || h.asked != 0 {
		t.Fatalf("rc=%d asked=%d %s", rc, h.asked, h.errb.String())
	}
}

func TestWindowEndsAndLocks(t *testing.T) {
	h := goldenHarness(t)
	h.pw = []string{pw}
	w := openWindowFor(t, h, "staging", "--idle", "1h")
	h.out.Reset()
	if rc := h.run("unlock", "--status"); rc != 0 || !strings.Contains(h.out.String(), "staging") || !strings.Contains(h.out.String(), "vault v.kdbx") {
		t.Fatalf("status rc=%d %s", rc, h.out.String())
	}
	if rc := h.run("lock", "--env", "staging"); rc != 0 || !strings.Contains(h.out.String(), "locked 'staging'") {
		t.Fatalf("lock rc=%d %s %s", rc, h.out.String(), h.errb.String())
	}
	select {
	case <-w.done:
		if w.rc != 0 || !strings.Contains(w.out.String(), "closed (locked)") {
			t.Fatalf("rc=%d %s", w.rc, w.out.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the window did not close")
	}
	if rc := h.run("unlock", "--status"); rc != 0 || !strings.Contains(h.out.String(), "no unlock window is open") {
		t.Fatalf("%s", h.out.String())
	}
	// after the lock a command asks again
	h.pw = nil
	h.asked = 0
	if rc := h.run("status", "--env", "staging"); rc != 1 || h.asked != 1 {
		t.Fatalf("rc=%d asked=%d", rc, h.asked)
	}
}

func TestWindowIdleEnd(t *testing.T) {
	h := goldenHarness(t)
	h.pw = []string{pw}
	w := openWindowFor(t, h, "staging", "--idle", "1s")
	select {
	case <-w.done:
		if w.rc != 0 || !strings.Contains(w.out.String(), "idle limit") {
			t.Fatalf("rc=%d %s", w.rc, w.out.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("no idle end")
	}
}

func TestWindowRefusesAWriteBackWhenTheVaultChanged(t *testing.T) {
	h := goldenHarness(t)
	h.pw = []string{pw}
	openWindowFor(t, h, "staging")
	h.pw = []string{pw}
	h.asked = 0
	base := filepath.Join(h.dir, "tmp")
	_ = os.Mkdir(base, 0o700)
	// a run is open in the window; then the vault file is changed behind its back
	l := &windowLink{h.env[holder.DirVar], holdID(h.env["ICEVAULT_VAULT"]), "staging"}
	resp, err := l.call(opSessionOpen, sessionOpenArgs{Site: ""})
	if err != nil || !resp.OK {
		t.Fatalf("%v %+v", err, resp)
	}
	if rc := h.run("set", "--env", "staging", "LISTEN_PORT=9292"); rc != 0 { // through the window: it does not count as a change behind its back
		t.Fatal(h.errb.String())
	}
	h.env[noWindowVar] = "1"
	h.pw = []string{pw}
	if rc := h.run("set", "--env", "staging", "LISTEN_PORT=9393"); rc != 0 { // directly: the file changes without the window
		t.Fatal(h.errb.String())
	}
	resp, err = l.call(opSessionSync, sessionSyncArgs{Site: ""})
	if err != nil || resp.OK || !strings.Contains(resp.Msg, "vault file changed") {
		t.Fatalf("%v %+v", err, resp)
	}
}

func TestWindowTreeHandedBackCannotEscape(t *testing.T) {
	h := goldenHarness(t)
	h.pw = []string{pw}
	openWindowFor(t, h, "staging")
	l := &windowLink{h.env[holder.DirVar], holdID(h.env["ICEVAULT_VAULT"]), "staging"}
	if resp, err := l.call(opSessionOpen, sessionOpenArgs{}); err != nil || !resp.OK {
		t.Fatalf("%v %+v", err, resp)
	}
	resp, err := l.call(opSessionSync, sessionSyncArgs{Files: []treeFile{{Rel: "../escape", Mode: 0o600, Data: []byte("x")}}})
	if err != nil || resp.OK {
		t.Fatalf("%v %+v", err, resp)
	}
	if _, err := os.Stat(filepath.Join(h.env[holder.DirVar], "escape")); err == nil {
		t.Fatal("a file escaped the tree")
	}
}

func TestWindowDirectoryAndLogsHoldNoSecret(t *testing.T) {
	h := goldenHarness(t)
	h.pw = []string{pw}
	w := openWindowFor(t, h, "staging")
	dir := h.env[holder.DirVar]
	st, err := os.Stat(dir)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("%v %v", st, err)
	}
	h.pw = nil
	if rc := h.run("set", "--env", "staging", "LISTEN_PORT=9494"); rc != 0 {
		t.Fatal(h.errb.String())
	}
	for _, s := range []string{w.out.String(), w.err.String()} {
		if strings.Contains(s, pw) || strings.Contains(s, "9494") {
			t.Fatalf("a value in the window's output: %s", s)
		}
	}
	ents, _ := os.ReadDir(dir)
	for _, en := range ents {
		if !strings.HasSuffix(en.Name(), ".sock") {
			t.Errorf("stray file in the window folder: %s", en.Name())
		}
	}
}

func TestWindowArgumentChecks(t *testing.T) {
	h := goldenHarness(t)
	h.asked = 0
	for _, c := range []struct {
		args []string
		rc   int
		want string
	}{
		{[]string{"unlock"}, 2, "unlock needs --env"},
		{[]string{"unlock", "--env", "staging", "--for", "13h"}, 2, "at most 12h0m0s"},
		{[]string{"unlock", "--env", "staging", "--for", "soon"}, 2, "is not a time"},
		{[]string{"unlock", "--env", "staging", "--idle", "0"}, 2, "is not a time"},
		{[]string{"unlock", "--env", "Bad"}, 1, "is not an environment name"},
		{[]string{"lock"}, 2, "lock needs --env E or --all"},
	} {
		if rc := h.run(c.args...); rc != c.rc || !strings.Contains(h.errb.String(), c.want) {
			t.Errorf("%v: rc=%d %s", c.args, rc, h.errb.String())
		}
	}
	if h.asked != 0 {
		t.Fatal("asked for the password")
	}
}
func TestWindowStaysOpenWhileARunIsGoing(t *testing.T) {
	h := goldenHarness(t)
	h.pw = []string{pw}
	w := openWindowFor(t, h, "staging", "--idle", "1s")
	l := &windowLink{h.env[holder.DirVar], holdID(h.env["ICEVAULT_VAULT"]), "staging"}
	resp, err := l.call(opSessionOpen, sessionOpenArgs{})
	if err != nil || !resp.OK {
		t.Fatalf("%v %+v", err, resp)
	}
	time.Sleep(2500 * time.Millisecond)
	select {
	case <-w.done:
		t.Fatalf("the window idled out under a run: %s", w.out.String())
	default:
	}
	if resp, err := l.call(opSessionEnd, sessionOpenArgs{}); err != nil || !resp.OK {
		t.Fatalf("%v %+v", err, resp)
	}
	select {
	case <-w.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the window did not idle out after the run ended")
	}
}
func TestWindowServesSettingsOfItsEnvironmentOnly(t *testing.T) {
	h := goldenHarness(t)
	h.env[noWindowVar] = "1"
	allFile := filepath.Join(h.dir, "all-before.json")
	if rc := h.run("settings", "--all", "--out", allFile); rc != 0 {
		t.Fatal(h.errb.String())
	}
	var before map[string]map[string]string
	b, _ := os.ReadFile(allFile)
	if err := json.Unmarshal(b, &before); err != nil || len(before) < 2 {
		t.Fatalf("want every environment without a window: %v %s", err, b)
	}
	delete(h.env, noWindowVar)
	h.pw = []string{pw}
	openWindowFor(t, h, "staging")
	h.pw = nil
	h.asked = 0
	out := filepath.Join(h.dir, "all.json")
	if rc := h.run("settings", "--all", "--out", out); rc != 0 {
		t.Fatalf("rc=%d %s", rc, h.errb.String())
	}
	var got map[string]map[string]string
	b, _ = os.ReadFile(out)
	if err := json.Unmarshal(b, &got); err != nil || len(got) != 1 || got["staging"] == nil {
		t.Fatalf("want staging only: %v %s", err, b)
	}
	if !strings.Contains(h.errb.String(), "an unlock window is open, so only 'staging' answered") || strings.Count(h.errb.String(), "\n") != 1 {
		t.Fatalf("stderr: %q", h.errb.String())
	}
	for k, v := range got["staging"] {
		if before["staging"][k] != v {
			t.Fatalf("%s differs from the unlocked answer", k)
		}
	}
	// the pair of the window's environment, to stdout
	if rc := h.run("settings", "--env", "staging", "--out", "-"); rc != 0 || h.out.Len() == 0 {
		t.Fatalf("rc=%d %s", rc, h.errb.String())
	}
	// another environment is not served: it asks (and there is no password here)
	if rc := h.run("settings", "--env", "prod", "--out", "-"); rc != 1 || !strings.Contains(h.errb.String(), NeedsOwner) {
		t.Fatalf("rc=%d %s", rc, h.errb.String())
	}
	if h.asked != 1 {
		t.Fatalf("asked %d", h.asked)
	}
	// the window answers the pair of its own environment
	l := &windowLink{h.env[holder.DirVar], holdID(h.env["ICEVAULT_VAULT"]), "staging"}
	if resp, err := l.call(opSettings, settingsArgs{}); err != nil || !resp.OK {
		t.Fatalf("%v %+v", err, resp)
	}
}
func TestWindowSeesAChangedProjectDescription(t *testing.T) {
	h := goldenHarness(t)
	h.pw = []string{pw}
	openWindowFor(t, h, "staging")
	h.pw = nil
	h.asked = 0
	// a key the description does not know is refused ...
	if rc := h.run("set", "--env", "staging", "ADDED_LATER=1"); rc != 1 || !strings.Contains(h.errb.String(), "not in the vault and not in the project description") {
		t.Fatalf("rc=%d %s", rc, h.errb.String())
	}
	// ... the description gains it while the window is open: the next request sees it, with no restart
	f := filepath.Join(h.root, "icevault-project.yaml")
	b, _ := os.ReadFile(f)
	s := strings.Replace(string(b), "  variables:\n    - name: NOTES_LABEL\n", "  variables:\n    - name: ADDED_LATER\n    - name: NOTES_LABEL\n", 1)
	if s == string(b) {
		t.Fatal("the example changed: edit the test")
	}
	if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := h.run("set", "--env", "staging", "ADDED_LATER=1"); rc != 0 || !strings.Contains(h.out.String(), "ADDED_LATER: (new) -> 1") {
		t.Fatalf("rc=%d %s %s", rc, h.out.String(), h.errb.String())
	}
	if h.asked != 0 {
		t.Fatalf("a prompt came up %d times", h.asked)
	}
}
