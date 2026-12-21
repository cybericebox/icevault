//go:build harness && !desktop

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cybericebox/icevault/internal/cli"
	"github.com/cybericebox/icevault/internal/desktop"
	"github.com/cybericebox/icevault/internal/example"
	"github.com/cybericebox/icevault/internal/holder"
)

func raw(s ...string) []json.RawMessage {
	out := make([]json.RawMessage, len(s))
	for i, x := range s {
		out[i] = json.RawMessage(x)
	}
	return out
}

// The harness runs the bound methods of the real App by name, as the Wails bridge does: exported methods with the right arguments only.
func TestHarnessCallsTheApp(t *testing.T) {
	a := desktop.New(desktop.Options{Unlocker: &desktop.MemoryUnlocker{Password: "throwaway"}})
	if r, st := call(a, "Status", nil); st != 200 || r.Data.(map[string]any)["locked"] != true {
		t.Fatalf("status: %d %v", st, r.Data)
	}
	if r, st := call(a, "Unlock", raw(`"password"`, `"throwaway"`)); st != 200 || r.Status != 200 {
		t.Fatalf("unlock: %d %+v", st, r)
	}
	if r, _ := call(a, "Read", raw(`"nav"`, `{}`)); r.Status != 200 {
		t.Fatalf("read: %+v", r)
	}
	for _, bad := range []struct {
		method string
		args   []json.RawMessage
		want   int
	}{{"lock", nil, 404}, {"Nope", nil, 404}, {"", nil, 404}, {"Unlock", raw(`"password"`), 400}, {"Unlock", raw(`1`, `2`), 400}} {
		if _, st := call(a, bad.method, bad.args); st != bad.want {
			t.Errorf("%s: %d, want %d", bad.method, st, bad.want)
		}
	}
}

// The page is the window's own, with the stand-in of the bridge loaded before adapter.js; the window's frontend itself has no harness script.
func TestHarnessPageLoadsTheShim(t *testing.T) {
	front, err := fs.Sub(frontendFS, "frontend")
	if err != nil {
		t.Fatal(err)
	}
	p, err := pageFS(front)
	if err != nil {
		t.Fatal(err)
	}
	body, err := desktop.BuildPage(p, "n")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `<script src="/harness.js"></script><script src="/adapter.js"></script>`) {
		t.Fatal("the shim is not loaded before the adapter")
	}
	if _, err := fs.Stat(front, "harness.js"); err == nil {
		t.Fatal("the window's frontend must not carry the harness script")
	}
}

// The window service over the real core: the application serves the unlock window of an environment of a throwaway vault, the commands of the command
// line use it with no prompt, and it is closed again. The sockets are in a folder of the test, never the user's.
func TestWindowServiceServesAThrowawayVault(t *testing.T) {
	dir, err := os.MkdirTemp("", "icv-w")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	password := "throwaway-" + randomHex(4)
	vaultFile, root, err := fileVault(dir, password)
	if err != nil {
		t.Fatal(err)
	}
	env := demoEnv(dir, root)
	orig := env.Getenv
	cfg := filepath.Join(dir, "config")
	env.Getenv = func(k string) string {
		switch k {
		case "ICEVAULT_CONFIG_DIR":
			return cfg
		case "ICEVAULT_VAULT":
			return vaultFile
		}
		return orig(k)
	}
	f := newFileVaults(env)
	if err := f.SetRoot(vaultFile, env.Root); err != nil {
		t.Fatal(err)
	}
	hold := filepath.Join(dir, "h")
	a := desktop.New(desktop.Options{Vaults: f, Vault: f.first(), Windows: windowService{base: env, holdDir: hold}, Clipboard: &memClipboard{}})
	if r := a.Unlock("password", password); r.Status != 200 {
		t.Fatalf("unlock: %+v", r)
	}
	// the example project marks one environment as production: no window for it
	forbidden := a.WindowStatus(example.Environments).Data.(map[string]any)["forbidden"].([]string)
	name := ""
	for _, e := range example.Environments {
		if !slices.Contains(forbidden, e) {
			name = e
			break
		}
	}
	if len(forbidden) == 0 || name == "" {
		t.Fatalf("forbidden %v, environments %v", forbidden, example.Environments)
	}
	if r := a.WindowOpen(forbidden[0], 5, 30); r.Status != 403 {
		t.Fatalf("production: %+v", r)
	}
	r := a.WindowOpen(name, 5, 30)
	if r.Status != 200 {
		t.Fatalf("open: %+v", r)
	}
	rows := r.Data.(map[string]any)["windows"].([]desktop.WindowRow)
	if len(rows) != 1 || rows[0].Env != name || !rows[0].Own {
		t.Fatalf("%+v", rows)
	}
	// the command line, with the same folder, runs without a password
	cl := cli.NewWindowEnv()
	cl.Out, cl.Err = io.Discard, io.Discard
	cl.Ask = func(string) ([]byte, error) { t.Error("a prompt came up"); return nil, errors.New("no prompt") }
	cl.Root = env.Root
	get := env.Getenv
	cl.Getenv = func(k string) string {
		if k == holder.DirVar {
			return hold
		}
		return get(k)
	}
	var out bytes.Buffer
	cl.Out = &out
	if rc := cli.Run([]string{"status", "--env", name}, cl); rc != 0 {
		t.Fatalf("status through the window: rc=%d", rc)
	}
	if out.Len() == 0 {
		t.Fatal("no answer through the window")
	}
	// a second window of the same environment is refused; closing ends it
	if r := a.WindowOpen(name, 5, 30); r.Status != 409 {
		t.Fatalf("second window: %+v", r)
	}
	if r := a.WindowClose(name); r.Status != 200 || len(r.Data.(map[string]any)["windows"].([]desktop.WindowRow)) != 0 {
		t.Fatalf("close: %+v", r)
	}
	// the application ending closes what it serves
	if r := a.WindowOpen(name, 5, 30); r.Status != 200 {
		t.Fatalf("open again: %+v", r)
	}
	a.Close()
	if rows, _ := cli.Windows(cli.WindowEnv(cl, vaultFile, env.Root)); len(rows) != 0 {
		t.Fatalf("a window survived the application: %+v", rows)
	}
}
