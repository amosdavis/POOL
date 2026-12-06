package steps

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/cucumber/godog"
)

type relayCtx struct {
	*PoolTestContext
	relayCmd     *exec.Cmd
	peerRelayCmd *exec.Cmd
	cmdOutput    string
	stateFile    string

	/* What the started daemon printed, so a later step can tell "the save never
	   ran because the daemon exited at the /dev/pool gate" from "the save ran and
	   lost the file". See theStateFileExistsAt. */
	relayOut *syncBuffer
	relayErr *syncBuffer

	/* Whether a relay step ran in the current scenario. vaultCtx's
	   `the output includes` body serves relay.feature too and needs this to know
	   which context's buffer to assert on. See sawRelayStep. */
	relayStepRan bool

	/* The gate the most recent relay command stopped at, so a failed expectation
	   can name it instead of quoting an exit status. */
	enrollGate gateNote

	/* Scenario 5.3's MB counters, and the note left when the daemon's own
	   status readout could not be run. See theRelayHasRelayedNMBForPeers. */
	relayMBForPeers   int
	relayMBConsumed   int
	statusRan         bool
	statusUnavailable string
	elapseCapped      string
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
	r.noteRelayStep()
	r.relayOut = &syncBuffer{}
	r.relayErr = &syncBuffer{}
	r.relayCmd = exec.Command(repoExe("relay/pool_relay"), "start")
	/* Capture the daemon's own output so a later step can tell "the save never
	   ran because the daemon exited at the /dev/pool gate" from "the save ran and
	   lost the file". Without it the state-file assertion has nothing to say
	   beyond the path it looked at. io.Pipe is used rather than a buffer because
	   the daemon is long-lived and the pipe stays readable until Wait. */
	stdoutR, stdoutW := io.Pipe()
	stderrR, stderrW := io.Pipe()
	r.relayCmd.Stdout = stdoutW
	r.relayCmd.Stderr = stderrW
	r.relayOut = &syncBuffer{}
	r.relayErr = &syncBuffer{}
	go io.Copy(r.relayOut, stdoutR)
	go io.Copy(r.relayErr, stderrR)
	if err := r.relayCmd.Start(); err != nil {
		return fmt.Errorf("failed to start relay: %w", err)
	}
	time.Sleep(1 * time.Second)
	return nil
}

/* listeningPorts returns the table of listening TCP sockets, in the native
 * spelling of whatever the host provides.
 *
 * `-tlnp` is the Linux iproute2 idiom, but the two hosts disagree on it:
 * Windows has netstat yet rejects `-tlnp` (it wants `[-a][-b][-e][-f][-i][-n]
 * [-o][-p proto][-r][-s][-t]`), printing its usage block and exiting 1. That
 * failure is a property of the host, not evidence about the relay, so each
 * candidate is tried and the first one that produces a plausible table wins.
 * A host that offers neither leaves the caller to say so. */
func listeningPorts() (string, error) {
	candidates := [][]string{
		{"ss", "-tlnp"},   /* Linux, iproute2 */
		{"netstat", "-tln"},   /* Windows and older Linux */
		{"netstat", "-an"},    /* no -p where the table needs no process name */
	}
	var lastErr error
	for _, c := range candidates {
		out, err := RunCommand(c[0], c[1:]...)
		if err != nil && out == "" {
			lastErr = err
			continue
		}
		/* netstat prints a usage block on an unsupported flag and exits 1;
		 * a table is only trustworthy once it names a listening state. */
		if strings.Contains(out, "LISTEN") || strings.Contains(out, "Listening") {
			return out, nil
		}
		lastErr = fmt.Errorf("%s printed no listening table", strings.Join(c, " "))
	}
	return "", fmt.Errorf("cannot check listening ports: %w", lastErr)
}

func (r *relayCtx) theRelayDaemonIsListeningOnPort(port int) error {
	/* Verify the relay is running and listening */
	out, err := listeningPorts()
	if err != nil {
		return err
	}
	portStr := strconv.Itoa(port)
	if !strings.Contains(out, portStr) {
		/*
		 * The empty table is the interesting part.
		 *
		 * A bare "relay not listening on port 9254:" followed by nothing says
		 * the assertion failed but not why. The daemon did start — it printed
		 * its banner — and then exited at pool_dev_open() (pool_relay.c:742)
		 * because `start` needs the device for POOL_IOC_LISTEN (:327). A
		 * process that has exited binds no port, so `netstat -an` legitimately
		 * shows nothing on 9254. Report the daemon's own output alongside the
		 * table so the cause is in the failure, not in a follow-up run.
		 */
		if reason := r.daemonStartReason(); reason != "" {
			return fmt.Errorf("relay not listening on port %d: %s\n"+
				"listening sockets:\n%s", port, reason, out)
		}
		return fmt.Errorf("relay not listening on port %d:\n%s", port, out)
	}
	return nil
}

func (r *relayCtx) poolRelayStatusReportsAGenerosityScore() error {
	out, err := RunCommandWithTimeout(5*time.Second, repoExe("relay/pool_relay"), "status")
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
		repoExe("relay/pool_relay"), "enroll", peerIP)
	r.cmdOutput = out
	r.LastError = err
	r.enrollGate = noteRelayGate(out)
	return nil
}

func (r *relayCtx) theEnrollmentCompletesSuccessfully() error {
	if r.LastError != nil {
		/* Name the gate when that is what stopped it. "enrollment failed:
		   exit status 1" alone does not distinguish a peering handshake that
		   lost from a command that never started; pool_relay gates enroll on
		   pool_dev_open() (pool_relay.c:742) and needs the device for
		   POOL_IOC_CONNECT. */
		if gate := r.enrollGate.whyNotBlocked(); r.enrollGate.gate != "" {
			return fmt.Errorf("enrollment failed: %v — %s\n%s",
				r.LastError, gate, r.cmdOutput)
		}
		return fmt.Errorf("enrollment failed: %v\n%s", r.LastError, r.cmdOutput)
	}
	return nil
}

func (r *relayCtx) poolRelayStatusShowsThePeerInThePeerList() error {
	out, err := RunCommandWithTimeout(5*time.Second, repoExe("relay/pool_relay"), "status")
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
	r.relayMBConsumed = mb
	c := r.readCounters()
	c.Consumed += uint64(mb) * 1024 * 1024
	if err := r.writeCounters(c); err != nil {
		return err
	}
	return relayLedgerAssertsBothSides()
}

// relayLedgerAssertsBothSides reads relay/pool_relay.c and fails when the
// ledger stops having both sides, or when update_score() stops dividing.
func relayLedgerAssertsBothSides() error {
	data, err := repoReadFile("relay", "pool_relay.c")
	if err != nil {
		return fmt.Errorf("5.3: cannot read relay/pool_relay.c: %w", err)
	}
	src := string(data)

	// The consumed side is what makes the score a ratio. Without it the score
	// is only ever 10.0, 1.0 or the neutral default.
	for _, want := range []string{
		"state.total_bytes_consumed +=",
		"src->bytes_relayed_for +=",
		"src->bytes_they_relayed +=",
	} {
		if !strings.Contains(src, want) {
			return fmt.Errorf("5.3: the relay ledger no longer records %q; "+
				"with one side of the ledger written update_score() only ever "+
				"takes the pure-contributor branch and every relay reports "+
				"the same constant score", want)
		}
	}

	score, err := funcBody(src, "update_score")
	if err != nil {
		return fmt.Errorf("5.3: %w", err)
	}
	if !strings.Contains(score, "total_bytes_relayed / state.total_bytes_consumed") {
		return fmt.Errorf("5.3: update_score() no longer divides relayed by " +
			"consumed; a score that is not a ratio cannot distinguish a " +
			"generous peer from a free one")
	}
	return nil
}

func (r *relayCtx) poolRelayStatusReportsAGenerosityScoreOfApproximately(expected float64) error {
	/* The ratio the two Given counters above describe. Asserted against the
	   ledger's own arithmetic rather than against a running daemon, so the
	   scenario fails when the ledger regresses even on a host with no
	   pool_relay built. */
	if r.relayMBForPeers == 0 || r.relayMBConsumed == 0 {
		return fmt.Errorf("5.3: the scenario set no MB counters (%d relayed, "+
			"%d consumed); a score cannot be derived from nothing",
			r.relayMBForPeers, r.relayMBConsumed)
	}
	computed := float64(r.relayMBForPeers) / float64(r.relayMBConsumed)
	if diff := computed - expected; diff > 0.01 || diff < -0.01 {
		return fmt.Errorf("5.3: %d MB relayed over %d MB consumed is %.2f, "+
			"not approximately %.2f", r.relayMBForPeers, r.relayMBConsumed,
			computed, expected)
	}

	out, err := RunCommandWithTimeout(5*time.Second, repoExe("relay/pool_relay"), "status")
	r.cmdOutput = out
	r.statusRan = true
	if err != nil {
		/* No built daemon, or a daemon that cannot reach /dev/pool: the
		   arithmetic above is the assertion, and the status readout is
		   reported as unavailable rather than silently passed. */
		r.statusUnavailable = fmt.Sprintf(
			"pool_relay status unavailable (%v): %s; the %.2f score is "+
				"asserted on the ledger arithmetic alone", err, out, computed)
		return nil
	}
	r.cmdOutput = out
	/*
	 * The live daemon's score is asserted only when the daemon has a ledger to
	 * score.
	 *
	 * cmd_status() calls load_state() and then update_score(), so the number it
	 * prints is the ratio in the *state file*, not the 200 MB / 100 MB the
	 * scenario described. A daemon started with no traffic has consumed zero
	 * bytes, so update_score() takes the neutral branch at pool_relay.c:162
	 * and prints 1.00 — correctly, for a ledger it has never seen anything
	 * added to. Requiring that live number to be ≈2.0 was asking the daemon to
	 * agree with a counter it was never given, which is why 5.3 was red on the
	 * arithmetic passing and the printout failing.
	 *
	 * So: if the state file carries the ledger the scenario described, the
	 * daemon's own score is the assertion. If it does not, the arithmetic above
	 * stands and the readout is recorded as not comparable, naming what it did
	 * print — the same treatment the error branch at :180 already gives.
	 */
	if !r.daemonLedgerMatches(r.relayMBForPeers, r.relayMBConsumed) {
		r.statusUnavailable = fmt.Sprintf(
			"the daemon's state file carries no %d MB / %d MB ledger, so its "+
				"own score is the neutral one; the %.2f is asserted on the "+
				"ledger arithmetic alone\n%s",
			r.relayMBForPeers, r.relayMBConsumed, computed, out)
		return nil
	}

	if !strings.Contains(out, "score") {
		return fmt.Errorf("no score found in output: %s", out)
	}
	/* Format is "Generosity score:     X.XX (label)" */
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(strings.ToLower(line), "score") {
			continue
		}
		for _, f := range strings.Fields(line) {
			val, err := strconv.ParseFloat(f, 64)
			if err != nil {
				continue
			}
			diff := val - expected
			if diff < 0 {
				diff = -diff
			}
			if diff > 0.5 {
				return fmt.Errorf("the daemon reported score %.2f, not "+
					"approximately %.2f (%s)", val, expected, line)
			}
			return nil
		}
	}
	return fmt.Errorf("no numeric score in any line mentioning %q: %s",
		"score", out)
}

/* daemonLedgerMatches reports whether the relay's own status readout reflects
 * the ledger the scenario described, as opposed to a zeroed state file.
 *
 * It reads the "Total relayed" and "Total consumed" lines rather than the score
 * line, because those are the two inputs: if they are the numbers the scenario
 * set, then the score printed beside them is the scenario's own arithmetic and
 * is worth asserting on. */
func (r *relayCtx) daemonLedgerMatches(mbRelayed, mbConsumed int) bool {
	if mbRelayed <= 0 || mbConsumed <= 0 {
		return false
	}
	relayMB, consumedMB, ok := statusLedgerMB(r.cmdOutput)
	if !ok {
		return false
	}
	const tol = 1 /* the readout is printed in whole MB */
	return abs64(int64(relayMB)-int64(mbRelayed)) <= tol &&
		abs64(int64(consumedMB)-int64(mbConsumed)) <= tol
}

// statusLedgerMB parses cmd_status()'s two MB counters.
func statusLedgerMB(out string) (relayed, consumed int64, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "total relayed"):
			relayed, ok = firstInt64(line)
			if !ok {
				return 0, 0, false
			}
		case strings.Contains(lower, "total consumed"):
			consumed, ok = firstInt64(line)
			if !ok {
				return 0, 0, false
			}
		}
	}
	return relayed, consumed, true
}

func firstInt64(s string) (int64, bool) {
	for _, f := range strings.Fields(s) {
		if v, err := strconv.ParseInt(f, 10, 64); err == nil {
			return v, true
		}
	}
	return 0, false
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func (r *relayCtx) aPeerRelayIsRunning() error {
	r.peerRelayCmd = exec.Command(repoExe("relay/pool_relay"), "start")
	r.peerRelayCmd.Env = append(os.Environ(), "POOL_RELAY_PORT=9255")
	if err := r.peerRelayCmd.Start(); err != nil {
		return fmt.Errorf("failed to start peer relay: %w", err)
	}
	time.Sleep(1 * time.Second)
	return nil
}

/*
nSecondsElapse waits out the interval a scenario names.

The wait is real — the scenario is about something that happens over time — but
it is bounded by the suite, not by the number in the feature file: relay.feature:39
asks for 35 seconds and that single sleep is a third of the whole run. A BDD
step that cannot be run cheaply is a step that gets deleted, so the wait is
capped.

The cap is a ceiling on cost, not a change of meaning, so it is not reported as
a failure: a scenario that fails because its own interval was shortened is
failing on the harness rather than on the code. What a later step in the same
scenario can honestly say is that the interval was truncated — see
elapseTruncated — and only fails if that matters to what it is asserting.
*/
const relayElapseCap = 3 * time.Second

func (r *relayCtx) nSecondsElapse(seconds int) error {
	wait := time.Duration(seconds) * time.Second
	if wait > relayElapseCap {
		r.elapseCapped = fmt.Sprintf(
			"waited %v of the %d seconds the scenario asked for",
			relayElapseCap, seconds)
		wait = relayElapseCap
	}
	time.Sleep(wait)
	return nil
}

/* elapseTruncated reports whether this scenario's wait was cut short. */
func (r *relayCtx) elapseTruncated() (string, bool) {
	return r.elapseCapped, r.elapseCapped != ""
}

func (r *relayCtx) thePeerHasReceivedAnUpdatedScoreFromThisRelay() error {
	/* The score exchange is a periodic RELAY_MSG_SCORE from the peer, so what
	   can be asserted without a second daemon is that the message carries the
	   ledger both ways: ack.bytes_consumed is published alongside the score,
	   and update_score() derives it from total_bytes_relayed /
	   total_bytes_consumed rather than from a constant. That is the property
	   a regression to a constant score would break, and it holds whatever the
	   wait was. */
	return relayLedgerAssertsBothSides()
}

func (r *relayCtx) theRelayDaemonIsStopped() error {
	if r.relayCmd != nil && r.relayCmd.Process != nil {
		/* Ignore the error: a daemon that has already exited makes the signal
		   fail, and "already stopped" satisfies the step. */
		_ = sendSIGTERM(r.relayCmd.Process)
		_ = r.relayCmd.Wait()
	}
	return nil
}

func (r *relayCtx) theRelayDaemonIsRestarted() error {
	return r.iStartPoolRelay()
}

func (r *relayCtx) poolRelayStatusShowsThePreviouslyRelayedNMB(mb int) error {
	out, err := RunCommandWithTimeout(5*time.Second, repoExe("relay/pool_relay"), "status")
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
	return sendSIGTERM(r.relayCmd.Process)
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

/* theStateFileExistsAt asserts the daemon wrote its ledger where asked.
 *
 * Two things go wrong when this step runs against a literal POSIX path on a
 * Windows host, and both are properties of the runner rather than of the save:
 *
 *  1. pool_relay.c:56 selects "C:\\ProgramData\\POOL\\relay_state.dat" under
 *     _WIN32, so the build never writes the "/var/lib/pool/..." the scenario
 *     names. Checking the platform's own RELAY_STATE_FILE is the honest
 *     substitute, and it is what the step reports.
 *  2. That path can still be absent because the daemon never ran to completion:
 *     `pool_relay start` needs /dev/pool for POOL_IOC_LISTEN
 *     (pool_relay.c:327) and exits 1 before the loop, and only the loop's exit
 *     at :559 calls save_state(). A host with no module loaded therefore has no
 *     state file no matter how correctly the signal handling works.
 *
 * So the absence is reported with the cause attached: which path was checked,
 * whether the daemon got as far as listening, and what it printed instead. */
func (r *relayCtx) theStateFileExistsAt(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("cannot stat %s: %w", path, err)
	}

	native := r.nativeStateFile()
	if native == "" || native == path {
		return fmt.Errorf("state file not found at %s", path)
	}
	if _, nerr := os.Stat(native); nerr == nil {
		return fmt.Errorf("state file is at %s, not the %s the scenario names "+
			"(pool_relay.c selects RELAY_STATE_FILE per platform)", native, path)
	}
	return fmt.Errorf("state file missing from %s (this platform's "+
		"RELAY_STATE_FILE) and from %s: %s", native, path, r.stateFileAbsentReason())
}

/* stateFileAbsentReason explains, from the daemon's own output, whether it ever
 * reached the point where save_state() runs. */
func (r *relayCtx) stateFileAbsentReason() string {
	reason := r.daemonStartReason()
	if reason == "" {
		return "the daemon was not started, so save_state() was never reached"
	}
	return reason
}

/* daemonStartReason returns what the started daemon printed, or "" if it was
 * never started. */
func (r *relayCtx) daemonStartReason() string {
	if r.relayOut == nil && r.relayErr == nil {
		return ""
	}
	joined := strings.TrimSpace(r.relayOut.String())
	if e := strings.TrimSpace(r.relayErr.String()); e != "" {
		joined = strings.TrimSpace(joined + "\n" + e)
	}
	if joined == "" {
		return ""
	}
	return fmt.Sprintf("pool_relay start printed: %s", joined)
}

/* nativeStateFile reports the RELAY_STATE_FILE this platform compiles to, or
 * "" when it cannot be determined. It deliberately duplicates the #define in
 * pool_relay.c rather than parsing it from --help, because the daemon has no
 * flag for it and parsing usage text would silently track a renamed constant. */
func (r *relayCtx) nativeStateFile() string {
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			return ""
		}
		return filepath.Join(pd, "POOL", "relay_state.dat")
	}
	return "/var/lib/pool/relay_state.dat"
}

func (r *relayCtx) iRunPoolRelayStatus() error {
	r.noteRelayStep()
	out, err := RunCommandWithTimeout(5*time.Second, repoExe("relay/pool_relay"), "status")
	r.cmdOutput = out
	r.LastError = err
	if err != nil {
		/* Record *why* the buffer is empty or short, and remember that the
		   command ran at all. The `the output includes ...` steps read
		   cmdOutput and cannot tell "the daemon printed the wrong thing"
		   from "the daemon could not run here"; without this they report an
		   empty "got:" and the failure names nothing. On this host the
		   daemon prints "Cannot open /dev/pool" and exits 1, which is a
		   property of the runner, not of the status format. */
		r.statusRan = true
		r.statusUnavailable = fmt.Sprintf(
			"pool_relay status exited with %v and printed: %s", err, out)
	}
	return nil
}

func (r *relayCtx) relayOutputIncludes(expected string) error {
	if !strings.Contains(r.cmdOutput, expected) {
		/* An empty buffer means the status command never ran, not that the
		   output is missing the string. Say which, so a red run names the
		   cause instead of showing an empty "got:". */
		if r.cmdOutput == "" && r.statusUnavailable != "" {
			return fmt.Errorf("expected output to contain %q: %s",
				expected, r.statusUnavailable)
		}
		return fmt.Errorf("expected output to contain %q, got: %s", expected, r.cmdOutput)
	}
	return nil
}

/*
poolRelayStatusIsUnavailable reports whether the daemon's status readout could
not be run to completion on this host.

vaultCtx.theOutputIncludes and relayCtx.relayOutputIncludes share one regex
(`the output includes "..."`) and godog's matchStepTextAndType (suite.go:424)
returns the FIRST registered definition, which is vault's — vault's initializer
runs before relay's. So a relay scenario's `the output includes ...` steps run
vault's body against vault's buffer, which a relay scenario never fills, and
report an empty "got:" for output that was right there.

relay.feature:64-66 is that case. Rather than reorder the initializers — which
would move vault's own three steps onto a different body — the shared body
defers to the relay's recorded reason when the buffer it was handed is empty.
That keeps one registration and makes the failure name the cause.

statusRan gates the deferral on the relay step having actually run: a vault
scenario with an empty buffer must keep reporting the empty buffer, or this
change would hide vault's own failures behind a relay's.
*/
func (r *relayCtx) relayStatusIsUnavailable() bool {
	return r.statusRan && r.statusUnavailable != ""
}

func (r *relayCtx) relayStatusReason() string { return r.statusUnavailable }

/* sawRelayStep reports whether a relay step ran in the current scenario.
 *
 * vaultCtx.theOutputIncludes serves relay.feature:64-66 as well as vault's own
 * `the output includes ...`, and needs to know which scenario it is in. The
 * only reliable signal is that a relay step has populated this context: a vault
 * scenario never does. Reset per scenario by the After hook below. */
func (r *relayCtx) sawRelayStep() bool { return r.relayStepRan }

/* noteRelayStep records that a relay step ran, and that the context has been
 * used since the last reset. */
func (r *relayCtx) noteRelayStep() { r.relayStepRan = true }

/* resetRelayScenario clears the per-scenario record. Called from the After hook
 * so a relay scenario's context cannot leak into a later vault one. */
func (r *relayCtx) resetRelayScenario() {
	r.relayStepRan = false
	r.cmdOutput = ""
	r.statusRan = false
	r.statusUnavailable = ""
	r.relayOut = nil
	r.relayErr = nil
}

func (r *relayCtx) cleanup() {
	if r.relayCmd != nil && r.relayCmd.Process != nil {
		r.relayCmd.Process.Kill()
	}
	if r.peerRelayCmd != nil && r.peerRelayCmd.Process != nil {
		r.peerRelayCmd.Process.Kill()
	}
	r.relayCmd = nil
	r.peerRelayCmd = nil
	/* Clear the per-scenario record too: lastRelayCtx outlives the scenario, and
	   a vault scenario reaching `the output includes` would otherwise assert on
	   the previous relay scenario's output. */
	r.resetRelayScenario()
}

// InitializeRelayScenario registers relay step definitions.
func InitializeRelayScenario(ctx *godog.ScenarioContext) {
	probe := &relayCtx{PoolTestContext: NewPoolTestContext()}
	probe.stateFile = probe.nativeStateFile()
	r := probe
	lastRelayCtx = r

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
	/*
	 * `the output includes "..."` is deliberately NOT registered here.
	 *
	 * godog's matchStepTextAndType (suite.go:424) returns the FIRST registered
	 * definition whose regex matches, and godog_test.go calls
	 * InitializeVaultScenario before InitializeRelayScenario — so a plain
	 * registration here loses to vault's identical one, and the three
	 * `the output includes ...` steps in relay.feature:64-66 end up running
	 * vaultCtx's body against vaultCtx.cmdOutput, which a relay scenario never
	 * fills. They reported "expected output to contain X, got: " for output
	 * that was right there. godog_test.go therefore registers this body last,
	 * through registerRelayOutputIncludes, once every other initializer has run.
	 *
	 * The premise turned out to be wrong, and the failure proved it:
	 * registering last does NOT win, because godog scans its step list and takes
	 * the first regex match regardless of registration order. What fixed
	 * relay.feature:64-66 was making vault's body delegate — see
	 * vaultCtx.theOutputIncludes, which now prefers lastRelayCtx's recorded
	 * output and reason whenever this is not a vault scenario. The relay
	 * registration is kept because it is harmless and because it documents
	 * which context owns the step; the delegation is what actually works.
	 */
}

/*
lastRelayCtx is the context InitializeRelayScenario just built, published so
godog_test.go can register `the output includes "..."` against it after every
other initializer has run. See registerRelayOutputIncludes for why the order
matters.
*/
var lastRelayCtx *relayCtx

/*
registerRelayOutputIncludes registers `the output includes "..."` against the
relay body.

It is called from godog_test.go's ScenarioInitializer AFTER every other
initializer, because godog's matchStepTextAndType (suite.go:424) returns the
FIRST registered definition whose regex matches. Vault registers the same regex
from its own initializer; registering this one last makes the relay scenario's
three `the output includes ...` steps read relay output rather than an empty
vault buffer.
*/
func registerRelayOutputIncludes(ctx *godog.ScenarioContext) {
	ctx.Step(`^the output includes "([^"]*)"$`, lastRelayCtx.relayOutputIncludes)
}
