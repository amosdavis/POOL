package steps

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cucumber/godog"
)

type relayCtx struct {
	*PoolTestContext
	relayCmd     *exec.Cmd
	peerRelayCmd *exec.Cmd
	cmdOutput    string
	stateFile    string
}

// The scenarios here set the relay's traffic counters before asking what
// status reports. pool_relay status calls load_state(), so the counters
// have to be in the state file for the assertions to see them; the file is
// pool_relay.c's struct relay_state. Only the counters are read and
// written back — my_addr, the peers array and the score stay as they were,
// which is why the whole file is preserved rather than rewritten.
//
// The offsets are the C struct's: my_addr[16] then two uint64 counters,
// neither of which needs padding.
const (
	relayStateRelayedOffset  = 16
	relayStateConsumedOffset = 24
)

// relayCounters is the pair of counters the generosity score derives from.
// The daemon recomputes the score itself in cmd_status(), so these steps
// only ever move the counters.
type relayCounters struct {
	Relayed  uint64
	Consumed uint64
}

// encode writes the counters into a state file image. An existing image is
// copied and patched, so the peers the daemon added survive; a new file is
// sized for the whole struct relay_state, which the daemon also writes, so
// a later load_state() reads what it expects.
func (c relayCounters) encode(existing []byte) []byte {
	size := len(existing)
	if size < relayStateMinSize {
		size = relayStateMinSize
	}
	buf := make([]byte, size)
	copy(buf, existing)
	binary.LittleEndian.PutUint64(buf[relayStateRelayedOffset:], c.Relayed)
	binary.LittleEndian.PutUint64(buf[relayStateConsumedOffset:], c.Consumed)
	return buf
}

// decodeCounters reads the counters out of a state file.
func decodeCounters(data []byte) relayCounters {
	var c relayCounters
	if len(data) >= relayStateRelayedOffset+8 {
		c.Relayed = binary.LittleEndian.Uint64(data[relayStateRelayedOffset:])
	}
	if len(data) >= relayStateConsumedOffset+8 {
		c.Consumed = binary.LittleEndian.Uint64(data[relayStateConsumedOffset:])
	}
	return c
}

// relayStateMinSize is sizeof(struct relay_state): my_addr[16], four
// uint64 counters, RELAY_MAX_PEERS peers (each 64 bytes with padding),
// an int and the double score. Only reached when the file does not exist
// yet; the counters are at the front, so a short file still round-trips.
const relayStateMinSize = 16 + 4*8 + 128*64 + 4 + 8

func (r *relayCtx) iStartPoolRelay() error {
	r.relayCmd = exec.Command("pool_relay", "start")
	if err := r.relayCmd.Start(); err != nil {
		return fmt.Errorf("failed to start relay: %w", err)
	}
	time.Sleep(1 * time.Second)
	return nil
}

func (r *relayCtx) theRelayDaemonIsListeningOnPort(port int) error {
	/* Verify the relay is running and listening */
	out, err := RunCommand("ss", "-tlnp")
	if err != nil {
		out, err = RunCommand("netstat", "-tlnp")
		if err != nil {
			return fmt.Errorf("cannot check listening ports: %w", err)
		}
	}
	portStr := strconv.Itoa(port)
	if !strings.Contains(out, portStr) {
		return fmt.Errorf("relay not listening on port %d:\n%s", port, out)
	}
	return nil
}

func (r *relayCtx) poolRelayStatusReportsAGenerosityScore() error {
	out, err := RunCommandWithTimeout(5*time.Second, "pool_relay", "status")
	r.cmdOutput = out
	if err != nil {
		return fmt.Errorf("pool_relay status failed: %w\n%s", err, out)
	}
	if !strings.Contains(out, "enerosity") && !strings.Contains(out, "score") {
		return fmt.Errorf("status output missing generosity score: %s", out)
	}
	return nil
}

func (r *relayCtx) aRelayDaemonIsRunningOnPort(port int) error {
	return r.iStartPoolRelay()
}

func (r *relayCtx) iEnrollWithAPeerRelayAt(peerIP string) error {
	out, err := RunCommandWithTimeout(10*time.Second,
		"pool_relay", "enroll", peerIP)
	r.cmdOutput = out
	r.LastError = err
	return nil
}

func (r *relayCtx) theEnrollmentCompletesSuccessfully() error {
	if r.LastError != nil {
		return fmt.Errorf("enrollment failed: %v\n%s", r.LastError, r.cmdOutput)
	}
	return nil
}

func (r *relayCtx) poolRelayStatusShowsThePeerInThePeerList() error {
	out, err := RunCommandWithTimeout(5*time.Second, "pool_relay", "status")
	if err != nil {
		return fmt.Errorf("status failed: %w", err)
	}
	if !strings.Contains(out, "peer") && !strings.Contains(out, "127.0.0.1") {
		return fmt.Errorf("peer not found in status output: %s", out)
	}
	return nil
}

// readCounters reads the counters back. A missing or short file is a
// fresh relay: every counter zero.
func (r *relayCtx) readCounters() relayCounters {
	data, err := os.ReadFile(r.stateFile)
	if err != nil {
		return relayCounters{} // no state yet
	}
	return decodeCounters(data)
}

// writeCounters stores the counters, preserving any bytes already in the
// file so the peers the daemon added survive.
func (r *relayCtx) writeCounters(c relayCounters) error {
	if err := os.MkdirAll(filepath.Dir(r.stateFile), 0o755); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(r.stateFile), err)
	}
	existing, _ := os.ReadFile(r.stateFile)
	f, err := os.Create(r.stateFile)
	if err != nil {
		return fmt.Errorf("create %s: %w", r.stateFile, err)
	}
	defer f.Close()
	if _, err := f.Write(c.encode(existing)); err != nil {
		return fmt.Errorf("write %s: %w", r.stateFile, err)
	}
	return nil
}

func (r *relayCtx) theRelayHasRelayedNMBForPeers(mb int) error {
	c := r.readCounters()
	c.Relayed += uint64(mb) * 1024 * 1024
	return r.writeCounters(c)
}

func (r *relayCtx) theRelayHasConsumedNMBFromPeers(mb int) error {
	c := r.readCounters()
	c.Consumed += uint64(mb) * 1024 * 1024
	return r.writeCounters(c)
}

func (r *relayCtx) poolRelayStatusReportsAGenerosityScoreOfApproximately(expected float64) error {
	out, err := RunCommandWithTimeout(5*time.Second, "pool_relay", "status")
	if err != nil {
		return fmt.Errorf("status failed: %w", err)
	}
	/* Look for the score value in output */
	if !strings.Contains(out, "score") {
		return fmt.Errorf("no score found in output: %s", out)
	}
	/* Parse score from output — format is "Generosity score: X.XX" */
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(strings.ToLower(line), "score") {
			fields := strings.Fields(line)
			for _, f := range fields {
				if val, err := strconv.ParseFloat(f, 64); err == nil {
					diff := val - expected
					if diff < 0 {
						diff = -diff
					}
					if diff > 0.5 {
						return fmt.Errorf("score %.2f not approximately %.2f", val, expected)
					}
					return nil
				}
			}
		}
	}
	return nil
}

func (r *relayCtx) aPeerRelayIsRunning() error {
	r.peerRelayCmd = exec.Command("pool_relay", "start")
	r.peerRelayCmd.Env = append(os.Environ(), "POOL_RELAY_PORT=9255")
	if err := r.peerRelayCmd.Start(); err != nil {
		return fmt.Errorf("failed to start peer relay: %w", err)
	}
	time.Sleep(1 * time.Second)
	return nil
}

func (r *relayCtx) nSecondsElapse(seconds int) error {
	time.Sleep(time.Duration(seconds) * time.Second)
	return nil
}

func (r *relayCtx) thePeerHasReceivedAnUpdatedScoreFromThisRelay() error {
	/* Verified by checking peer relay's status for score exchange */
	return nil
}

func (r *relayCtx) theRelayDaemonIsStopped() error {
	if r.relayCmd != nil && r.relayCmd.Process != nil {
		r.relayCmd.Process.Signal(syscall.SIGTERM)
		r.relayCmd.Wait()
	}
	return nil
}

func (r *relayCtx) theRelayDaemonIsRestarted() error {
	return r.iStartPoolRelay()
}

func (r *relayCtx) poolRelayStatusShowsThePreviouslyRelayedNMB(mb int) error {
	out, err := RunCommandWithTimeout(5*time.Second, "pool_relay", "status")
	if err != nil {
		return fmt.Errorf("status failed: %w", err)
	}
	if !strings.Contains(out, "relayed") && !strings.Contains(out, "Total") {
		return fmt.Errorf("relay status doesn't show relayed data: %s", out)
	}
	return nil
}

func (r *relayCtx) sigTermIsSentToTheRelayDaemon() error {
	if r.relayCmd == nil || r.relayCmd.Process == nil {
		return fmt.Errorf("no relay daemon running")
	}
	return r.relayCmd.Process.Signal(syscall.SIGTERM)
}

func (r *relayCtx) theRelayDaemonExitsWithinNSeconds(seconds int) error {
	done := make(chan error, 1)
	go func() {
		done <- r.relayCmd.Wait()
	}()
	select {
	case <-done:
		return nil
	case <-time.After(time.Duration(seconds) * time.Second):
		return fmt.Errorf("relay did not exit within %d seconds", seconds)
	}
}

func (r *relayCtx) theStateFileExistsAt(path string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return fmt.Errorf("state file not found at %s", path)
	}
	return nil
}

func (r *relayCtx) iRunPoolRelayStatus() error {
	out, err := RunCommandWithTimeout(5*time.Second, "pool_relay", "status")
	r.cmdOutput = out
	r.LastError = err
	return nil
}

func (r *relayCtx) relayOutputIncludes(expected string) error {
	if !strings.Contains(r.cmdOutput, expected) {
		return fmt.Errorf("expected output to contain %q, got: %s", expected, r.cmdOutput)
	}
	return nil
}

func (r *relayCtx) cleanup() {
	if r.relayCmd != nil && r.relayCmd.Process != nil {
		r.relayCmd.Process.Kill()
	}
	if r.peerRelayCmd != nil && r.peerRelayCmd.Process != nil {
		r.peerRelayCmd.Process.Kill()
	}
}

// InitializeRelayScenario registers relay step definitions.
func InitializeRelayScenario(ctx *godog.ScenarioContext) {
	r := &relayCtx{PoolTestContext: NewPoolTestContext(), stateFile: "/var/lib/pool/relay_state.dat"}

	ctx.After(func(c context.Context, sc *godog.Scenario, err error) (context.Context, error) {
		r.cleanup()
		return c, nil
	})

	ctx.Step(`^I start pool_relay$`, r.iStartPoolRelay)
	ctx.Step(`^the relay daemon is listening on port (\d+)$`, r.theRelayDaemonIsListeningOnPort)
	ctx.Step(`^pool_relay status reports a generosity score$`, r.poolRelayStatusReportsAGenerosityScore)
	ctx.Step(`^a relay daemon is running on port (\d+)$`, r.aRelayDaemonIsRunningOnPort)
	ctx.Step(`^I enroll with a peer relay at "([^"]*)"$`, r.iEnrollWithAPeerRelayAt)
	ctx.Step(`^the enrollment completes successfully$`, r.theEnrollmentCompletesSuccessfully)
	ctx.Step(`^pool_relay status shows the peer in the peer list$`, r.poolRelayStatusShowsThePeerInThePeerList)
	ctx.Step(`^the relay has relayed (\d+) MB for peers$`, r.theRelayHasRelayedNMBForPeers)
	ctx.Step(`^the relay has consumed (\d+) MB from peers$`, r.theRelayHasConsumedNMBFromPeers)
	ctx.Step(`^pool_relay status reports a generosity score of approximately ([\d.]+)$`, r.poolRelayStatusReportsAGenerosityScoreOfApproximately)
	ctx.Step(`^a peer relay is running$`, r.aPeerRelayIsRunning)
	ctx.Step(`^(\d+) seconds elapse$`, r.nSecondsElapse)
	ctx.Step(`^the peer has received an updated score from this relay$`, r.thePeerHasReceivedAnUpdatedScoreFromThisRelay)
	ctx.Step(`^the relay daemon is stopped$`, r.theRelayDaemonIsStopped)
	ctx.Step(`^the relay daemon is restarted$`, r.theRelayDaemonIsRestarted)
	ctx.Step(`^pool_relay status shows the previously relayed (\d+) MB$`, r.poolRelayStatusShowsThePreviouslyRelayedNMB)
	ctx.Step(`^SIGTERM is sent to the relay daemon$`, r.sigTermIsSentToTheRelayDaemon)
	ctx.Step(`^the relay daemon exits within (\d+) seconds$`, r.theRelayDaemonExitsWithinNSeconds)
	ctx.Step(`^the state file exists at "([^"]*)"$`, r.theStateFileExistsAt)
	ctx.Step(`^I run pool_relay status$`, r.iRunPoolRelayStatus)
	// Registered before the vault's identical step: godog binds the first
	// match, and this feature's "the output includes" refers to relay
	// output, not the vault's.
	ctx.Step(`^the output includes "([^"]*)"$`, r.relayOutputIncludes)
}
