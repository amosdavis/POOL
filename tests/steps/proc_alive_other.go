//go:build !windows

package steps

/* windowsPIDExists exists so the shared step code can ask "is this PID alive"
 * without a build tag at each call site. Only the Windows implementation needs
 * a syscall; every other GOOS reaches the answer through Signal(0), so the
 * body is never called and needs no platform type. */
func windowsPIDExists(pid int) bool {
	return false
}

/* terminateProcess is the Windows-only termination helper. Every other GOOS
 * reaches "please stop" through Signal(SIGTERM), so the body is unused. */
func terminateProcess(pid int) error {
	return nil
}