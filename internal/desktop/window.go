package desktop

import (
	"errors"
	"sort"
	"sync"
	"time"
)

// The unlock window of an environment, served by the application (the same window as "icevault unlock --env E --for 5h"): the person has unlocked the
// vault here, picks an environment and a time, and the commands of that environment then run without a prompt, on the socket of the window. The
// application only starts and stops it; the server is the command line's (internal/cli ServeWindow), with the same protocol, policy and limits.
//
// The key of a window lives in the memory of this process, so a window that this application serves ends when the application ends. It does not end
// when the application locks (the idle lock drops the screen, not the windows: they have their own end time and idle limit), and the application does
// not end by itself for lack of use while one is open. Windows of the command line are listed and can be closed here, but are never owned.

// Window limits the page shows; the service enforces them.
const (
	WindowMaxFor      = 12 * time.Hour
	WindowIdleDefault = 30 * time.Minute
)

// WindowRow is an open window of the chosen vault.
type WindowRow struct {
	Env    string    `json:"env"`
	Ends   time.Time `json:"ends"`
	IdleAt time.Time `json:"idle_at"` // zero while a run holds the window open
	Busy   bool      `json:"busy"`
	Own    bool      `json:"own"` // served by this application
}

// WindowService is the window server as the App needs it (cmd/icevault-desktop implements it over internal/cli).
type WindowService interface {
	// Forbidden says the project never allows a window for env (production, unlock-window: forbidden).
	Forbidden(core Core, env string) bool
	// Check refuses what the window must not be, before anything starts; it returns the idle limit that applies.
	Check(core Core, env string, forD, idle time.Duration) (time.Duration, error)
	// Serve serves the window until it ends and returns why. ready is called once it listens. It takes what it needs of core (the key copy).
	Serve(core Core, env string, forD, idle time.Duration, stop <-chan struct{}, ready func()) (string, error)
	// List lists the open windows of the chosen vault, those of the command line included.
	List(core Core) ([]WindowRow, error)
	// Lock closes the window of env, whoever serves it.
	Lock(core Core, env string) error
}

// ErrWindowOpen and ErrWindowForbidden are what a WindowService.Check answers for those two refusals (the page has words for them).
var (
	ErrWindowOpen      = errors.New("a window of this environment is open already")
	ErrWindowForbidden = errors.New("no window for this environment")
)

type ownWindow struct {
	stop chan struct{}
	done chan struct{}
}

func (a *App) windows() WindowService { return a.o.Windows }

// WindowStatus is the state of the window screen: the open windows, the environments of envs that never get one, and the limits.
func (a *App) WindowStatus(envs []string) Response {
	if a.windows() == nil {
		return fail(404, "window_off")
	}
	core, e := a.store()
	if e != nil {
		return answer(e)
	}
	rows, err := a.windows().List(core)
	if err != nil {
		return fail(500, "window_failed")
	}
	a.mu.Lock()
	for i := range rows {
		if w := a.wins[rows[i].Env]; w != nil {
			rows[i].Own = true
		}
	}
	a.mu.Unlock()
	sort.Slice(rows, func(i, j int) bool { return rows[i].Env < rows[j].Env })
	forbidden := []string{}
	for _, e := range envs {
		if a.windows().Forbidden(core, e) {
			forbidden = append(forbidden, e)
		}
	}
	return ok(map[string]any{"windows": rows, "forbidden": forbidden, "max_minutes": int(WindowMaxFor / time.Minute), "idle_minutes": int(WindowIdleDefault / time.Minute)})
}

// WindowOpen opens the window of env for minutes (idleMinutes without a request ends it earlier).
func (a *App) WindowOpen(env string, minutes, idleMinutes int) Response {
	if a.windows() == nil {
		return fail(404, "window_off")
	}
	core, e := a.store()
	if e != nil {
		return answer(e)
	}
	forD, idle := time.Duration(minutes)*time.Minute, time.Duration(idleMinutes)*time.Minute
	if minutes <= 0 || forD > WindowMaxFor || idleMinutes <= 0 {
		return fail(400, "window_time")
	}
	if a.windows().Forbidden(core, env) {
		return fail(403, "window_forbidden")
	}
	idle, err := a.windows().Check(core, env, forD, idle)
	switch {
	case errors.Is(err, ErrWindowOpen):
		return fail(409, "window_open")
	case errors.Is(err, ErrWindowForbidden):
		return fail(403, "window_forbidden")
	case err != nil:
		return fail(409, "window_failed")
	}
	w := &ownWindow{stop: make(chan struct{}), done: make(chan struct{})}
	a.mu.Lock()
	if a.wins == nil {
		a.wins = map[string]*ownWindow{}
	}
	if a.wins[env] != nil {
		a.mu.Unlock()
		return fail(409, "window_open")
	}
	a.wins[env] = w
	a.mu.Unlock()
	ready := make(chan struct{})
	var once sync.Once
	failed := make(chan error, 1)
	go func() {
		defer close(w.done)
		_, serr := a.windows().Serve(core, env, forD, idle, w.stop, func() { once.Do(func() { close(ready) }) })
		a.mu.Lock()
		if a.wins[env] == w {
			delete(a.wins, env)
		}
		a.mu.Unlock()
		if serr != nil {
			failed <- serr
		}
		once.Do(func() { close(ready) })
	}()
	<-ready
	select {
	case <-failed:
		return fail(409, "window_failed")
	default:
	}
	a.say("unlock window open for an environment")
	return a.WindowStatus([]string{env})
}

// WindowClose closes the window of env: the same as "icevault lock --env E".
func (a *App) WindowClose(env string) Response {
	if a.windows() == nil {
		return fail(404, "window_off")
	}
	core, e := a.store()
	if e != nil {
		return answer(e)
	}
	if err := a.windows().Lock(core, env); err != nil {
		return fail(409, "window_failed")
	}
	a.mu.Lock()
	w := a.wins[env]
	a.mu.Unlock()
	if w != nil {
		select {
		case <-w.done:
		case <-time.After(5 * time.Second):
		}
	}
	return a.WindowStatus([]string{env})
}

// windowsOwned is how many windows this application serves now.
func (a *App) windowsOwned() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.wins)
}

// closeWindows ends every window this application serves (the program ends).
func (a *App) closeWindows() {
	a.mu.Lock()
	list := make([]*ownWindow, 0, len(a.wins))
	for _, w := range a.wins {
		list = append(list, w)
	}
	a.mu.Unlock()
	for _, w := range list {
		select {
		case <-w.stop:
		default:
			close(w.stop)
		}
	}
	for _, w := range list {
		select {
		case <-w.done:
		case <-time.After(5 * time.Second):
		}
	}
}
