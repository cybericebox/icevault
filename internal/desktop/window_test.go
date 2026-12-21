package desktop

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// fakeWindows stands for the window server: a window "listens" until it is stopped or locked.
type fakeWindows struct {
	mu        sync.Mutex
	forbidden map[string]bool
	rows      map[string]WindowRow
	locks     map[string]chan struct{}
	checkErr  error
	serveErr  error
	serves    []string
	lastFor   time.Duration
	lastIdle  time.Duration
	listErr   error
}

func newFakeWindows() *fakeWindows {
	return &fakeWindows{forbidden: map[string]bool{"prod": true}, rows: map[string]WindowRow{}, locks: map[string]chan struct{}{}}
}

func (f *fakeWindows) Forbidden(_ Core, env string) bool { return f.forbidden[env] }
func (f *fakeWindows) Check(_ Core, env string, forD, idle time.Duration) (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.checkErr != nil {
		return 0, f.checkErr
	}
	if _, open := f.rows[env]; open {
		return 0, ErrWindowOpen
	}
	return min(idle, forD), nil
}
func (f *fakeWindows) Serve(_ Core, env string, forD, idle time.Duration, stop <-chan struct{}, ready func()) (string, error) {
	f.mu.Lock()
	if f.serveErr != nil {
		f.mu.Unlock()
		return "", f.serveErr
	}
	lock := make(chan struct{})
	f.locks[env] = lock
	f.rows[env] = WindowRow{Env: env, Ends: time.Now().Add(forD), IdleAt: time.Now().Add(idle)}
	f.serves = append(f.serves, env)
	f.lastFor, f.lastIdle = forD, idle
	f.mu.Unlock()
	ready()
	reason := "stopped"
	select {
	case <-stop:
	case <-lock:
		reason = "locked"
	}
	f.mu.Lock()
	delete(f.rows, env)
	delete(f.locks, env)
	f.mu.Unlock()
	return reason, nil
}
func (f *fakeWindows) List(_ Core) ([]WindowRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []WindowRow
	for _, r := range f.rows {
		out = append(out, r)
	}
	return out, nil
}
func (f *fakeWindows) Lock(_ Core, env string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ch := f.locks[env]; ch != nil {
		close(ch)
		delete(f.locks, env)
		return nil
	}
	delete(f.rows, env) // a window of the command line: gone when it takes the lock
	return nil
}

func windowApp(t *testing.T, w WindowService) *App {
	t.Helper()
	a := New(Options{Unlocker: &MemoryUnlocker{Password: "pw"}, Windows: w})
	if r := a.Unlock("password", "pw"); r.Status != 200 {
		t.Fatal(r)
	}
	return a
}

func code(r Response) string {
	m, _ := r.Data.(map[string]any)
	c, _ := m[keyCode].(string)
	return c
}

func TestWindowOpensListsAndCloses(t *testing.T) {
	w := newFakeWindows()
	a := windowApp(t, w)
	r := a.WindowOpen("test", 180, 30)
	if r.Status != 200 {
		t.Fatalf("%+v", r)
	}
	if w.lastFor != 3*time.Hour || w.lastIdle != 30*time.Minute {
		t.Fatalf("time %s idle %s", w.lastFor, w.lastIdle)
	}
	rows := r.Data.(map[string]any)["windows"].([]WindowRow)
	if len(rows) != 1 || rows[0].Env != "test" || !rows[0].Own {
		t.Fatalf("%+v", rows)
	}
	if a.windowsOwned() != 1 {
		t.Fatal("the application does not count its window")
	}
	// a second window of the same environment is refused
	if c := code(a.WindowOpen("test", 60, 30)); c != "window_open" {
		t.Fatalf("second window: %q", c)
	}
	// the list shows a window of the command line, which is not ours
	w.mu.Lock()
	w.rows["stage"] = WindowRow{Env: "stage", Ends: time.Now().Add(time.Hour)}
	w.mu.Unlock()
	st := a.WindowStatus([]string{"test", "stage", "prod"})
	if st.Status != 200 {
		t.Fatal(st)
	}
	d := st.Data.(map[string]any)
	if got := d["forbidden"].([]string); len(got) != 1 || got[0] != "prod" {
		t.Fatalf("forbidden: %v", got)
	}
	own := map[string]bool{}
	for _, r := range d["windows"].([]WindowRow) {
		own[r.Env] = r.Own
	}
	if !own["test"] || own["stage"] || len(own) != 2 {
		t.Fatalf("own: %v", own)
	}
	// close ours, and the one of the command line
	if r := a.WindowClose("test"); r.Status != 200 {
		t.Fatal(r)
	}
	if a.windowsOwned() != 0 {
		t.Fatal("the closed window is still counted")
	}
	if r := a.WindowClose("stage"); r.Status != 200 || len(r.Data.(map[string]any)["windows"].([]WindowRow)) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestWindowPolicyIsTheCommandLines(t *testing.T) {
	w := newFakeWindows()
	a := windowApp(t, w)
	for name, c := range map[string]struct {
		env           string
		minutes, idle int
		want          string
	}{
		"production":   {"prod", 60, 30, "window_forbidden"},
		"over 12 h":    {"test", 12*60 + 1, 30, "window_time"},
		"no time":      {"test", 0, 30, "window_time"},
		"no idle time": {"test", 60, 0, "window_time"},
	} {
		if got := code(a.WindowOpen(c.env, c.minutes, c.idle)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if len(w.serves) != 0 {
		t.Fatalf("a refused window was served: %v", w.serves)
	}
	if r := a.WindowOpen("test", 12*60, 30); r.Status != 200 {
		t.Fatalf("12 hours is the longest and is allowed: %+v", r)
	}
	a.closeWindows()
	// the check of the service (an environment the vault does not hold, ...) is a refusal, not a window
	w.checkErr = errors.New("a path /private/leak that must not reach the page")
	r := a.WindowOpen("stage", 60, 30)
	if code(r) != "window_failed" || r.Status != 409 {
		t.Fatalf("%+v", r)
	}
	w.checkErr = ErrWindowForbidden
	if got := code(a.WindowOpen("stage", 60, 30)); got != "window_forbidden" {
		t.Fatal(got)
	}
	// a server that cannot start answers a code, not its text
	w.checkErr, w.serveErr = nil, errors.New("socket /private/leak")
	if r := a.WindowOpen("stage", 60, 30); code(r) != "window_failed" || a.windowsOwned() != 0 {
		t.Fatalf("%+v owned %d", r, a.windowsOwned())
	}
}

func TestWindowNeedsAnUnlockedVaultAndAService(t *testing.T) {
	a := New(Options{Unlocker: &MemoryUnlocker{Password: "pw"}, Windows: newFakeWindows()})
	if r := a.WindowOpen("test", 60, 30); r.Status != 423 {
		t.Fatalf("locked: %+v", r)
	}
	if r := a.WindowStatus(nil); r.Status != 423 {
		t.Fatalf("locked: %+v", r)
	}
	b := New(Options{Unlocker: &MemoryUnlocker{Password: "pw"}})
	_ = b.Unlock("password", "pw")
	if r := b.WindowOpen("test", 60, 30); code(r) != "window_off" {
		t.Fatalf("no service: %+v", r)
	}
	if b.Status().Data.(map[string]any)["windows"] != false {
		t.Fatal("the page is told there are windows")
	}
}

// The windows this application serves outlive its lock and keep it from ending by itself, and end with it.
func TestWindowsOutliveTheLockAndEndWithTheProgram(t *testing.T) {
	w := newFakeWindows()
	quit := make(chan struct{}, 1)
	now := time.Now()
	a := New(Options{Unlocker: &MemoryUnlocker{Password: "pw"}, Windows: w, Quit: func() { quit <- struct{}{} }, ExitAfter: time.Minute, Idle: time.Minute, Clock: func() time.Time { return now }})
	_ = a.Unlock("password", "pw")
	if r := a.WindowOpen("test", 60, 30); r.Status != 200 {
		t.Fatal(r)
	}
	a.Lock()
	w.mu.Lock()
	open := len(w.rows)
	w.mu.Unlock()
	if open != 1 {
		t.Fatal("the lock closed the window")
	}
	now = now.Add(time.Hour) // idle for longer than the exit time
	a.tick()
	select {
	case <-quit:
		t.Fatal("the program ended by itself while it serves a window")
	default:
	}
	a.Close() // the person ends the program
	select {
	case <-quit:
	default:
		t.Fatal("the program did not end")
	}
	w.mu.Lock()
	open = len(w.rows)
	w.mu.Unlock()
	if open != 0 || a.windowsOwned() != 0 {
		t.Fatalf("a window survived the program: %d %d", open, a.windowsOwned())
	}
}

func TestWindowEndsByItselfAndLeavesTheList(t *testing.T) {
	w := newFakeWindows()
	a := windowApp(t, w)
	_ = a.WindowOpen("test", 60, 30)
	_ = w.Lock(nil, "test") // the command line closes it, or the time is over
	deadline := time.Now().Add(2 * time.Second)
	for a.windowsOwned() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if a.windowsOwned() != 0 {
		t.Fatal("an ended window is still counted")
	}
	if r := a.WindowOpen("test", 60, 30); r.Status != 200 {
		t.Fatalf("it can be opened again: %+v", r)
	}
	a.closeWindows()
}

// A time of the person's own: from one minute to twelve hours, and an idle limit that is never longer than the window.
func TestWindowTakesAnyTimeFromOneMinuteToTwelveHours(t *testing.T) {
	w := newFakeWindows()
	a := windowApp(t, w)
	for _, minutes := range []int{1, 45, 7 * 60, 12 * 60} {
		if r := a.WindowOpen("test", minutes, 1); r.Status != 200 {
			t.Fatalf("%d minutes: %+v", minutes, r)
		}
		if w.lastFor != time.Duration(minutes)*time.Minute {
			t.Fatalf("%d minutes became %s", minutes, w.lastFor)
		}
		a.closeWindows()
		deadline := time.Now().Add(2 * time.Second)
		for a.windowsOwned() != 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
	}
	for _, minutes := range []int{0, -5, 12*60 + 1, 100000} {
		if got := code(a.WindowOpen("test", minutes, 30)); got != "window_time" {
			t.Errorf("%d minutes: %q", minutes, got)
		}
	}
	// an idle limit longer than the window is cut to it, as the command line does
	if r := a.WindowOpen("test", 20, 30); r.Status != 200 || w.lastIdle != 20*time.Minute {
		t.Fatalf("idle %s: %+v", w.lastIdle, r)
	}
	a.closeWindows()
}
