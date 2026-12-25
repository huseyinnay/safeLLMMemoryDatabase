//go:build linux

package netguard

import (
	"syscall"
)

const prSetDumpable = 4

// LockdownProcessMemory disables core dumps (RLIMIT_CORE=0) and marks the process non-dumpable
// (PR_SET_DUMPABLE=0) so decrypted user memories and AES keys in RAM cannot be dumped to disk
// or attached via ptrace.
func LockdownProcessMemory() error {
	rlim := &syscall.Rlimit{Cur: 0, Max: 0}
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, rlim); err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
