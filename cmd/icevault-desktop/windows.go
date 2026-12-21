//go:build desktop || harness

package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/cybericebox/icevault/internal/cli"
	"github.com/cybericebox/icevault/internal/desktop"
	"github.com/cybericebox/icevault/internal/holder"
)

// windowService is desktop.WindowService over internal/cli: the unlock window of an environment, served by the application for the vault of the core.
type windowService struct {
	base *cli.Env
	// holdDir replaces the folder of the window sockets (the demo and the harness never use the user's).
	holdDir string
}

// demoHoldDir is a folder of its own for the window sockets of a demo or a harness run ("" for a real run: the user's folder). It is removed with the temp
// folders of the run by the system; the sockets are removed when their windows end.
func demoHoldDir(demo bool) string {
	if !demo {
		return ""
	}
	dir, err := os.MkdirTemp("", "icv-")
	if err != nil {
		return ""
	}
	return dir
}

var errNoWindowCore = errors.New("this core cannot serve a window")

// envOf is the command environment of the vault of core.
func (s windowService) envOf(core desktop.Core) (*cli.Env, *modelCore, error) {
	m, ok := core.(*modelCore)
	if !ok || m.v == nil {
		return nil, nil, errNoWindowCore
	}
	base := s.base
	if m.env != nil {
		base = m.env
	}
	e := cli.WindowEnv(base, m.v.Path(), m.root)
	if s.holdDir != "" {
		get := e.Getenv
		e.Getenv = func(k string) string {
			if k == holder.DirVar {
				return s.holdDir
			}
			return get(k)
		}
	}
	return e, m, nil
}

func (s windowService) Forbidden(core desktop.Core, env string) bool {
	e, _, err := s.envOf(core)
	return err == nil && cli.WindowEnvForbidden(e, env)
}

func (s windowService) Check(core desktop.Core, env string, forD, idle time.Duration) (time.Duration, error) {
	e, _, err := s.envOf(core)
	if err != nil {
		return 0, err
	}
	if cli.WindowEnvForbidden(e, env) {
		return 0, desktop.ErrWindowForbidden
	}
	rows, lerr := cli.Windows(e)
	if lerr != nil {
		return 0, lerr
	}
	for _, r := range rows {
		if r.Env == env {
			return 0, desktop.ErrWindowOpen
		}
	}
	return cli.CheckWindow(e, env, forD, idle)
}

func (s windowService) Serve(core desktop.Core, env string, forD, idle time.Duration, stop <-chan struct{}, ready func()) (string, error) {
	e, m, err := s.envOf(core)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	key := m.v.Key() // a copy of its own: the window goes on when the application locks
	m.mu.Unlock()
	if key == nil {
		return "", fmt.Errorf("the vault is closed")
	}
	return cli.ServeWindow(e, key, env, forD, idle, stop, ready, func(string) {})
}

func (s windowService) List(core desktop.Core) ([]desktop.WindowRow, error) {
	e, _, err := s.envOf(core)
	if err != nil {
		return nil, err
	}
	rows, err := cli.Windows(e)
	if err != nil {
		return nil, err
	}
	out := make([]desktop.WindowRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, desktop.WindowRow{Env: r.Env, Ends: r.Ends, IdleAt: r.IdleAt, Busy: r.Busy, Own: r.Own})
	}
	return out, nil
}

func (s windowService) Lock(core desktop.Core, env string) error {
	e, _, err := s.envOf(core)
	if err != nil {
		return err
	}
	return cli.LockWindow(e, env)
}
