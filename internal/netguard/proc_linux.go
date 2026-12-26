//go:build linux

package netguard

import (
	"syscall"
)

const (
	prSetDumpable   = 4
	prSetNoNewPrivs = 38
)

// LockdownProcessMemory disables core dumps (RLIMIT_CORE=0), marks the process non-dumpable
// (PR_SET_DUMPABLE=0), and enforces PR_SET_NO_NEW_PRIVS=1 so decrypted user memories and AES
// keys in RAM cannot be dumped to disk, attached via ptrace, or escalated.
func LockdownProcessMemory() error {
	rlim := &syscall.Rlimit{Cur: 0, Max: 0}
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, rlim); err != nil {
		return err
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return errno
	}
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return errno
	}
	return nil
}
