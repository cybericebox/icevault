package cli

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/cybericebox/icevault/internal/holder"
	"github.com/cybericebox/icevault/internal/render"
	"github.com/cybericebox/icevault/pkg/vault"
)

// The unlock window for another front end: the desktop application unlocks the vault itself and serves the window of an environment on the same socket
// and with the same protocol as "icevault unlock", so the commands of that environment run without a prompt. The policy is the command's.

// WindowForOK is the shortest and longest a window may stay open and the idle limit it starts with.
const (
	WindowMaxFor  = holder.MaxFor
	WindowIdleDef = windowIdleDefault
)

// WindowInfo is an open window of this vault: the environment, the end of the time, the end for lack of requests (zero while a run holds it open) and
// whether the process that serves it is this one.
type WindowInfo struct {
	Env    string
	Ends   time.Time
	IdleAt time.Time
	Busy   bool
	PID    int
	Own    bool
}

// WindowEnv is e made to work on the vault at path of the project checkout root (the application keeps one environment for every vault it lists).
func WindowEnv(e *Env, path, root string) *Env {
	c := *e
	get := e.Getenv
	c.Getenv = func(k string) string {
		if k == "ICEVAULT_VAULT" {
			return path
		}
		return get(k)
	}
	c.Root = root
	c.desc, c.descErr = nil, nil
	return &c
}

// WindowEnvForbidden says the project description marks env as one that never gets a window (production, or unlock-window: forbidden).
func WindowEnvForbidden(e *Env, env string) bool {
	d, err := e.description()
	if err != nil {
		return false
	}
	return d.WindowForbidden(env)
}

// CheckWindow refuses what a window of env for forD (idle idleD) must not be, before the vault is touched: a time over WindowMaxFor, an environment
// that is forbidden or unknown, a window open already. It returns the idle limit that applies (never longer than the window).
func CheckWindow(e *Env, env string, forD, idleD time.Duration) (time.Duration, error) {
	if forD <= 0 || forD > holder.MaxFor {
		return 0, fail("the window is open for more than 0 and at most %s", holder.MaxFor)
	}
	if idleD <= 0 {
		return 0, fail("the idle limit must be longer than 0")
	}
	if err := checkWindowPlace(e, env); err != nil {
		return 0, err
	}
	return min(idleD, forD), nil
}

// ServeWindow serves the window of env of the vault at path until the time is over, the idle limit passes, a client locks it or stop is closed, and
// returns why it ended. ready is called once the socket listens. ServeWindow takes the key and wipes it when it returns. Call CheckWindow first.
func ServeWindow(e *Env, key *vault.Key, env string, forD, idleD time.Duration, stop <-chan struct{}, ready func(), log func(string)) (string, error) {
	defer key.Wipe()
	path, err := vaultPath(e)
	if err != nil {
		return "", err
	}
	plat, err := loadProject(e)
	if err != nil {
		return "", err
	}
	v, err := vault.Reopen(path, key)
	if err != nil {
		return "", fail("the vault cannot be read: %v", err)
	}
	o, err := openModelOn(e, path, plat, v)
	if err != nil {
		return "", err
	}
	if !render.Holds(o.snap, env) {
		o.close()
		return "", fail("the vault holds nothing for '%s'", env)
	}
	o.close()
	noCoreDump()
	cfg := windowConfig(e, path, key, env, forD, idleD, log)
	cfg.Ready = ready
	return holder.Serve(cfg, stop)
}

// Windows lists the live windows of this vault, those of other processes (the command line) included.
func Windows(e *Env) ([]WindowInfo, error) {
	path, err := vaultPath(e)
	if err != nil {
		return nil, err
	}
	dir := holder.Dir(e.Getenv)
	list, err := holder.List(dir)
	if err != nil {
		return nil, err
	}
	var out []WindowInfo
	for _, en := range list {
		if en.Stale || en.ID != holdID(path) {
			continue
		}
		in := en.Info
		out = append(out, WindowInfo{Env: in.Env, Ends: in.Ends, IdleAt: in.IdleAt, Busy: in.Busy, PID: in.PID, Own: in.PID == os.Getpid()})
	}
	return out, nil
}

// LockWindow closes the window of env of this vault (what "icevault lock --env E" does), whoever serves it.
func LockWindow(e *Env, env string) error {
	path, err := vaultPath(e)
	if err != nil {
		return err
	}
	dir := holder.Dir(e.Getenv)
	resp, err := holder.Call(dir, holdID(path), env, holder.Request{Op: holder.OpLock}, 5*time.Second)
	if err != nil {
		if errors.Is(err, holder.ErrNone) {
			return nil // it ended already
		}
		return fail("the window for '%s' did not take the lock: %v", env, err)
	}
	if !resp.OK {
		return fail("the window for '%s' did not take the lock", env)
	}
	return nil
}

// VaultFile is the file name of the vault the window env works on (for the page).
func VaultFile(e *Env) string {
	if p, err := vaultPath(e); err == nil {
		return filepath.Base(p)
	}
	return ""
}
