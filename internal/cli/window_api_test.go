//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybericebox/icevault/internal/holder"
	"github.com/cybericebox/icevault/pkg/vault"
)

// The window another front end serves (the desktop application): the same socket and protocol as "icevault unlock", the same policy.

func TestAppServedWindowRunsTheCommandsWithoutAPrompt(t *testing.T) {
	h := goldenHarness(t)
	d, err := os.MkdirTemp("", "ih")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	h.env[holder.DirVar] = filepath.Join(d, "h")
	e := h.newEnv()

	// the application has the vault unlocked: it hands the window a copy of the key
	path := h.env["ICEVAULT_VAULT"]
	v, err := vault.Open(path, vault.Credentials{Password: []byte(pw)})
	if err != nil {
		t.Fatal(err)
	}
	key := v.Key()
	v.Close()

	// the policy of the command line
	if _, err := CheckWindow(e, "prod", time.Hour, time.Hour); err == nil || !strings.Contains(err.Error(), "production") {
		t.Fatalf("prod must be refused before anything starts: %v", err)
	}
	if _, err := CheckWindow(e, "staging", 13*time.Hour, time.Hour); err == nil {
		t.Fatal("more than 12 hours")
	}
	if _, err := CheckWindow(e, "staging", 0, time.Hour); err == nil {
		t.Fatal("no time")
	}
	if !WindowEnvForbidden(e, "prod") || WindowEnvForbidden(e, "staging") {
		t.Fatal("the forbidden environments")
	}
	idle, err := CheckWindow(e, "staging", 20*time.Minute, time.Hour)
	if err != nil || idle != 20*time.Minute {
		t.Fatalf("the idle limit is never longer than the window: %s %v", idle, err)
	}

	stop := make(chan struct{})
	ready := make(chan struct{})
	ended := make(chan string, 1)
	go func() {
		reason, err := ServeWindow(e, key, "staging", time.Minute, time.Minute, stop, func() { close(ready) }, func(string) {})
		if err != nil {
			reason = "error: " + err.Error()
		}
		ended <- reason
	}()
	select {
	case <-ready:
	case r := <-ended:
		t.Fatalf("the window did not start: %s", r)
	case <-time.After(20 * time.Second):
		t.Fatal("the window did not listen")
	}

	// listed, with its end time; a second one for the same environment is refused
	rows, err := Windows(e)
	if err != nil || len(rows) != 1 || rows[0].Env != "staging" || !rows[0].Own || !rows[0].Ends.After(time.Now()) {
		t.Fatalf("%+v %v", rows, err)
	}
	if _, err := CheckWindow(e, "staging", time.Hour, time.Hour); err == nil || !strings.Contains(err.Error(), "open already") {
		t.Fatalf("a second window: %v", err)
	}

	// the command line uses it with no prompt: the same as with a window of "icevault unlock"
	h.pw = nil
	h.asked = 0
	if rc := h.run("status", "--env", "staging"); rc != 0 {
		t.Fatalf("rc=%d %s %s", rc, h.out.String(), h.errb.String())
	}
	if h.asked != 0 {
		t.Fatalf("a prompt came up %d times", h.asked)
	}
	// and another environment is not served by it
	if rc := h.run("status", "--env", "prod"); rc == 0 && h.asked == 0 {
		t.Fatal("the window of staging served prod")
	}

	// "icevault lock" ends it, whoever started it; so does LockWindow
	if rc := h.run("lock", "--env", "staging"); rc != 0 {
		t.Fatal(h.errb.String())
	}
	select {
	case r := <-ended:
		if r != "locked" {
			t.Fatalf("ended by %q", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the window did not end")
	}
	if rows, _ := Windows(e); len(rows) != 0 {
		t.Fatalf("a closed window is listed: %+v", rows)
	}
	if err := LockWindow(e, "staging"); err != nil {
		t.Fatalf("locking a window that is gone is not an error: %v", err)
	}
}

func TestAppServedWindowEndsWhenStopped(t *testing.T) {
	h := goldenHarness(t)
	d, err := os.MkdirTemp("", "ih")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	h.env[holder.DirVar] = filepath.Join(d, "h")
	e := h.newEnv()
	v, err := vault.Open(h.env["ICEVAULT_VAULT"], vault.Credentials{Password: []byte(pw)})
	if err != nil {
		t.Fatal(err)
	}
	key := v.Key()
	v.Close()
	stop, ready, ended := make(chan struct{}), make(chan struct{}), make(chan string, 1)
	go func() {
		r, _ := ServeWindow(e, key, "staging", time.Minute, time.Minute, stop, func() { close(ready) }, func(string) {})
		ended <- r
	}()
	<-ready
	close(stop) // the application ends
	select {
	case r := <-ended:
		if r != "stopped" {
			t.Fatal(r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the window outlived its server")
	}
	if rows, _ := Windows(e); len(rows) != 0 {
		t.Fatalf("%+v", rows)
	}
}

// A vault that holds nothing for the environment gets no window.
func TestAppServedWindowNeedsTheEnvironmentInTheVault(t *testing.T) {
	h := goldenHarness(t)
	d, _ := os.MkdirTemp("", "ih")
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	h.env[holder.DirVar] = filepath.Join(d, "h")
	v, err := vault.Open(h.env["ICEVAULT_VAULT"], vault.Credentials{Password: []byte(pw)})
	if err != nil {
		t.Fatal(err)
	}
	key := v.Key()
	v.Close()
	_, err = ServeWindow(h.newEnv(), key, "dev", time.Minute, time.Minute, make(chan struct{}), func() {}, func(string) {})
	if err == nil {
		t.Fatal("a window for an environment the vault does not hold")
	}
}
