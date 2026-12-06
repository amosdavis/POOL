//go:build windows

package steps

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

/* windowsPIDExists reports whether a PID is still in the process table.
 *
 * os.Process.Signal(syscall.Signal(0)) is the POSIX liveness probe, and the
 * Windows implementation of Signal accepts only os.Kill and os.Interrupt --
 * everything else returns "not supported by windows". Rather than read that as
 * "dead", ask the OS: OpenProcess succeeds for a live PID and fails with
 * ERROR_INVALID_PARAMETER once the process is gone and its last handle closed.
 *
 * PROCESS_QUERY_INFORMATION is what syscall exports on every Go version this
 * repo builds with; golang.org/x/sys/windows has the narrower
 * PROCESS_QUERY_LIMITED_INFORMATION but adding a module dependency for one
 * constant is not worth it. The bridge, relay and daemon are all children of
 * the test process, so the handle is always obtainable. */
func windowsPIDExists(pid int) bool {
	h, err := syscall.OpenProcess(syscall.PROCESS_QUERY_INFORMATION,
		false, uint32(pid))
	if err != nil {
		return false
	}
	syscall.CloseHandle(h)
	return true
}

/* terminateProcess asks Windows to end a process.
 *
 * os.Process.Kill() opens the target with PROCESS_TERMINATE, and that open is
 * what failed with "Access is denied" -- the child was already gone and its last
 * handle closed by the time the step ran, so the PID no longer existed. Reporting
 * that as the scenario's failure named the wrong subject: the relay had exited,
 * which is precisely what the step is waiting for.
 *
 * So the OS is asked directly: a PID that cannot be opened for termination is
 * either already dead (success for our purposes) or unopenable for a reason the
 * taskkill fallback can settle. */
func terminateProcess(pid int) error {
	h, err := syscall.OpenProcess(syscall.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		if !windowsPIDExists(pid) {
			return nil
		}
		/* Live but not openable with the access we asked for. Fall back to the
		   shell utility so the request still reaches the child. */
		out, kerr := exec.Command("taskkill", "/PID", strconv.Itoa(pid), "/F").CombinedOutput()
		if kerr != nil {
			return fmt.Errorf("TerminateProcess: %w (and taskkill: %v: %s)",
				err, kerr, strings.TrimSpace(string(out)))
		}
		return nil
	}
	defer syscall.CloseHandle(h)
	syscall.TerminateProcess(h, 0)
	return nil
}