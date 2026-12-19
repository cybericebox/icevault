//go:build !windows

package cli

import "syscall"

// noCoreDump keeps the unlock window, which holds the key of the vault in memory, from leaving a core file.
func noCoreDump() { _ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0}) }
