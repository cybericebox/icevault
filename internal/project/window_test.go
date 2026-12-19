package project

import (
	"strings"
	"testing"

	"github.com/cybericebox/icevault/internal/example"
)

func withWindow(t *testing.T, format, block string) (*Description, error) {
	t.Helper()
	s := strings.Replace(string(example.Description()), "format: 2", "format: "+format, 1)
	s = strings.Replace(s, "products:\n", block+"products:\n", 1)
	return Parse([]byte(s))
}

func TestUnlockWindowDefaultRefusesProductionNames(t *testing.T) {
	d, err := Parse(example.Description())
	if err != nil {
		t.Fatal(err)
	}
	for env, want := range map[string]bool{"prod": true, "production": true, "staging": false, "dev": false} {
		if d.WindowForbidden(env) != want {
			t.Errorf("%s: want %v", env, want)
		}
	}
}

func TestUnlockWindowListReplacesTheDefault(t *testing.T) {
	d, err := withWindow(t, "4", "unlock-window:\n  forbidden: [live, staging]\n")
	if err != nil {
		t.Fatal(err)
	}
	if !d.WindowForbidden("live") || !d.WindowForbidden("staging") || d.WindowForbidden("prod") {
		t.Fatal("the list must replace the default")
	}
	d, err = withWindow(t, "4", "unlock-window:\n  forbidden: []\n")
	if err != nil {
		t.Fatal(err)
	}
	if d.WindowForbidden("prod") {
		t.Fatal("an empty list allows every environment")
	}
}

func TestUnlockWindowNeedsFormat4AndRealNames(t *testing.T) {
	if _, err := withWindow(t, "3", "unlock-window:\n  forbidden: [prod]\n"); err == nil || !strings.Contains(err.Error(), "needs format 4") {
		t.Fatal(err)
	}
	if _, err := withWindow(t, "4", "unlock-window:\n  forbidden: [Prod!]\n"); err == nil || !strings.Contains(err.Error(), "not an environment name") {
		t.Fatal(err)
	}
}
