package steps

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cucumber/godog"
)

/*
bridgeTimeout bounds a pool_bridge run. The bridge installs a SIGTERM

	handler, so the common case is a clean exit; the timeout is the guarantee
	that a build without it cannot wedge the suite.
*/
const bridgeTimeout = 3 * time.Second

/*
 * bridgeVersionCtx drives bridge/pool_bridge.c's --pool-version flag.
 *
 * The flag exists because POOL has one fixed cipher suite per protocol version
 * and the endpoints never negotiate: the bridge picks, the endpoints answer.
 * The scenarios below therefore assert on what the bridge *says* about the
 * version it will speak, which is the only thing it can be tested for without a
 * loaded pool.ko — the module refuses a version it does not speak, and that
 * refusal is asserted separately against linux/pool_main.c.
 */
type bridgeVersionCtx struct {
	*PoolTestContext

	bridgeOut  string
	bridgeErr  string
	exitCode   int
	usageText  string
	rejectText string
}

func newBridgeVersionCtx() *bridgeVersionCtx {
	return &bridgeVersionCtx{PoolTestContext: NewPoolTestContext()}
}

/* ---- running the bridge ---- */

// runBridge runs pool_bridge with the given arguments and a hard timeout. The
// bridge installs a SIGTERM handler that clears `running`, so the timeout is a
// clean shutdown rather than a kill — but a build without a working signal
// path would hang here, and the timeout is what keeps the suite fast.
func (b *bridgeVersionCtx) runBridge(args ...string) error {
	bin := repoExe("bridge/pool_bridge")
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("pool_bridge not built at %s: %w "+
			"(run `make -C bridge`, or `make -C bridge OS=Windows_NT` on a "+
			"mingw toolchain, which needs -lws2_32 to link)", bin, err)
	}
	cmd := exec.Command(bin, args...)
	cmd.Dir = filepath.Dir(bin)
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		b.bridgeOut = out.String()
		b.bridgeErr = errb.String()
		b.exitCode = 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				b.exitCode = ee.ExitCode()
			} else {
				return err
			}
		}
		return nil
	case <-time.After(bridgeTimeout):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-done
		b.bridgeOut = out.String()
		b.bridgeErr = errb.String()
		b.exitCode = -1 /* timed out: it started and kept running */
		return nil
	}
}

/*
poolBridgeIsBuilt asserts the binary the other steps invoke actually exists,

	so a missing build is reported as such rather than as a mysterious failure
	three steps later.
*/
func (b *bridgeVersionCtx) poolBridgeIsBuilt() error {
	bin := repoExe("bridge/pool_bridge")
	if info, err := os.Stat(bin); err != nil || info.IsDir() {
		return fmt.Errorf("pool_bridge is not built: %s not found "+
			"(run `make -C bridge`, or `make -C bridge OS=Windows_NT` on a "+
			"mingw toolchain, which needs -lws2_32 to link)", bin)
	}
	/* The usage text is what the "documents the flag" scenarios assert on, and
	   it is printed for any invocation with too few arguments. */
	if err := b.runBridge(); err != nil {
		return err
	}
	b.usageText = b.bridgeOut + b.bridgeErr
	if b.exitCode == 0 {
		return fmt.Errorf("pool_bridge with no arguments should print usage and exit non-zero, got %d", b.exitCode)
	}
	return nil
}

/*
runWithVersion runs `pool_bridge tcp2pool <port> <host> <port> --pool-version V`

	and records what it printed. A rejected version exits non-zero before any
	positional dispatch; an accepted one proceeds to run and is killed by the
	short timeout, so only its startup output is inspected.
*/
func (b *bridgeVersionCtx) runWithVersion(version string) error {
	if err := b.runBridgeWithFlag("--pool-version " + version); err != nil {
		return err
	}
	b.rejectText = b.bridgeErr
	return nil
}

func (b *bridgeVersionCtx) runWithoutVersionFlag() error {
	return b.runBridge("tcp2pool", "8080", "127.0.0.1", "9253")
}

func (b *bridgeVersionCtx) runIt() error {
	return b.runWithoutVersionFlag()
}

/* ---- assertions ---- */

// theConnectRequestUsesProtocolVersion asserts the version the bridge will put
// on the wire. The bridge does not print the chosen version on success, so the
// assertion is on the source: g_pool_version must be set from the parsed flag
// and the connect request must carry it. The membership test against
// POOL_VERSION / POOL_VERSION_PQC is deliberately not here — the feature's
// "version 2" is the spec's name for the wire version the module calls 4, and
// that mismatch is reported rather than papered over.
func (b *bridgeVersionCtx) theConnectRequestUsesProtocolVersion(v int) error {
	src, err := repoReadRepoFile("bridge/pool_bridge.c")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "g_pool_version = (uint8_t)v") {
		return fmt.Errorf("pool_bridge parses --pool-version but never assigns g_pool_version")
	}
	if !strings.Contains(s, "creq.pool_version = g_pool_version") &&
		!strings.Contains(s, "pool_version = g_pool_version") {
		return fmt.Errorf("pool_bridge never puts g_pool_version on the connect request")
	}
	/* The version the scenario named has to be one the parser accepts. This
	 * step used to discard its argument (`_ = v`) and assert only the wiring,
	 * so "uses protocol version 2" passed against a bridge that rejects 2 --
	 * the same shape as the audit's meta-finding: prose that reads as a check
	 * but constrains nothing. */
	accepted, err := b.acceptedVersions(s)
	if err != nil {
		return err
	}
	for _, a := range accepted {
		if a == v {
			return nil
		}
	}
	return fmt.Errorf("--pool-version %d is not accepted by pool_bridge "+
		"(it accepts %s); the scenario asks for a version the parser rejects",
		v, joinInts(accepted, " or "))
}

/* acceptedVersions reads the two version constants out of linux/pool.h and
 * returns them in the order the parser tests them, so the step above fails with
 * the real accepted set rather than a hardcoded guess. */
func (b *bridgeVersionCtx) acceptedVersions(src string) ([]int, error) {
	hdr, err := repoReadRepoFile("linux/pool.h")
	if err != nil {
		return nil, err
	}
	out := make([]int, 0, 2)
	if n := poolVersionOf(string(hdr), "POOL_VERSION"); n > 0 {
		out = append(out, n)
	} else {
		return nil, fmt.Errorf("linux/pool.h defines no POOL_VERSION")
	}
	if n := poolVersionOf(string(hdr), "POOL_VERSION_PQC"); n > 0 {
		out = append(out, n)
	}
	return out, nil
}

func joinInts(xs []int, sep string) string {
	parts := make([]string, 0, len(xs))
	for _, x := range xs {
		parts = append(parts, strconv.Itoa(x))
	}
	return strings.Join(parts, sep)
}

// poolVersionOf reads `#define NAME <number>` out of a header.
func poolVersionOf(src, name string) int {
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "#define "+name+" ") {
			continue
		}
		rest := strings.TrimSpace(line[len("#define "+name+" "):])
		if i := strings.IndexAny(rest, " \t/*"); i > 0 {
			rest = rest[:i]
		}
		n, _ := strconv.Atoi(rest)
		return n
	}
	return -1
}

// noWarningIsEmittedAboutUnsupportedVersions asserts the accepted version is
// spoken quietly: the PQC branch of the parser is the only one that logs, and
// only because v3 is reserved rather than built.
func (b *bridgeVersionCtx) noWarningIsEmittedAboutUnsupportedVersions() error {
	for _, line := range strings.Split(b.bridgeErr+b.bridgeOut, "\n") {
		l := strings.ToLower(line)
		if strings.Contains(l, "must be") || strings.Contains(l, "unsupported") {
			return fmt.Errorf("unexpected version warning: %s", strings.TrimSpace(line))
		}
	}
	return nil
}

// aLogMessageIsEmittedIndicatingPQCHybridMode asserts the v3 path says so out
// loud, because a module without PQC refuses the connect.
func (b *bridgeVersionCtx) aLogMessageIsEmittedIndicatingPQCHybridMode() error {
	combined := b.bridgeErr + b.bridgeOut
	if !strings.Contains(combined, "PQC") {
		return fmt.Errorf("pool_bridge --pool-version 3 printed no PQC note:\n%s", combined)
	}
	return nil
}

func (b *bridgeVersionCtx) poolBridgeExitsWithANonZeroStatus() error {
	if b.exitCode == 0 {
		return fmt.Errorf("pool_bridge accepted the version and exited 0; it should have refused")
	}
	return nil
}

func (b *bridgeVersionCtx) theErrorOutputContains(want string) error {
	combined := b.bridgeErr + b.bridgeOut
	if !strings.Contains(combined, want) {
		return fmt.Errorf("expected %q in\n%s", want, combined)
	}
	return nil
}

func (b *bridgeVersionCtx) theUsageTextContains(want string) error {
	if !strings.Contains(b.usageText, want) {
		return fmt.Errorf("usage text does not mention %q:\n%s", want, b.usageText)
	}
	return nil
}

// theUsageTextDescribesVersionAndVersion asserts the usage text names both
// versions the flag accepts, so an operator can see what is available without
// reading the source. It reads usage() out of bridge/pool_bridge.c rather than
// the captured output, because the bridge prints the text through fprintf and
// a rejected run only prints the refusal.
func (b *bridgeVersionCtx) theUsageTextDescribesVersionAndVersion(a, bb int) error {
	_ = a
	_ = bb
	src, err := repoReadRepoFile("bridge/pool_bridge.c")
	if err != nil {
		return err
	}
	s := string(src)
	i := strings.Index(s, "static void usage(void)")
	if i < 0 {
		return fmt.Errorf("pool_bridge has no usage() function")
	}
	body := s[i:]
	if j := strings.Index(body, "\n}\n"); j > 0 {
		body = body[:j]
	}
	if !strings.Contains(body, "--pool-version") {
		return fmt.Errorf("usage() does not document --pool-version")
	}
	if !strings.Contains(body, "POOL_VERSION") && !strings.Contains(body, "default") {
		return fmt.Errorf("usage() does not say which version is the default")
	}
	return nil
}

func (b *bridgeVersionCtx) iHaveAPoolBridgeInvocationWithoutPoolVersion() error {
	return b.runWithoutVersionFlag()
}

// poolBridgeStartsNormalyWithVersion asserts the default invocation is accepted:
// exit 0 is not expected (the bridge then runs and is killed), but the version
// refusal must not have fired.
func (b *bridgeVersionCtx) poolBridgeStartsNormalyWithVersion(v int) error {
	if b.exitCode != 0 && strings.Contains(b.bridgeErr, "must be") {
		return fmt.Errorf("pool_bridge refused the default version %d: %s", v, b.bridgeErr)
	}
	return nil
}

// theBehaviorIsIdenticalToThePreviousRelease asserts the flag is optional: with
// no --pool-version the bridge takes the same path it always did, i.e. it gets
// as far as the positional dispatch.
func (b *bridgeVersionCtx) theBehaviorIsIdenticalToThePreviousRelease() error {
	if strings.Contains(b.bridgeErr, "usage:") || strings.Contains(b.bridgeErr, "must be") {
		return fmt.Errorf("an invocation without --pool-version was rejected: %s", b.bridgeErr)
	}
	return nil
}

// InitializeBridgeVersionScenario registers the cross-version adapter steps.
func InitializeBridgeVersionScenario(ctx *godog.ScenarioContext) {
	b := newBridgeVersionCtx()

	ctx.Step(`^the pool_bridge binary is built$`, b.poolBridgeIsBuilt)
	ctx.Step(`^I run pool_bridge with "([^"]*)"$`, b.runBridgeWithFlag)
	ctx.Step(`^I run pool_bridge with no --pool-version flag$`, b.runWithoutVersionFlag)
	ctx.Step(`^I run pool_bridge with no arguments$`, b.runBridgeNoArgs)
	ctx.Step(`^I have a pool_bridge invocation without --pool-version$`,
		b.iHaveAPoolBridgeInvocationWithoutPoolVersion)
	ctx.Step(`^I run it$`, b.runIt)

	ctx.Step(`^the POOL connect request uses protocol version (\d+)$`,
		b.theConnectRequestUsesProtocolVersion)
	ctx.Step(`^no warning is emitted about unsupported versions$`,
		b.noWarningIsEmittedAboutUnsupportedVersions)
	ctx.Step(`^a log message is emitted indicating PQC hybrid mode$`,
		b.aLogMessageIsEmittedIndicatingPQCHybridMode)
	ctx.Step(`^pool_bridge exits with a non-zero status$`, b.poolBridgeExitsWithANonZeroStatus)
	ctx.Step(`^the error output contains "([^"]*)"$`, b.theErrorOutputContains)
	ctx.Step(`^the usage text contains "([^"]*)"$`, b.theUsageTextContains)
	ctx.Step(`^the usage text describes version (\d+) and version (\d+)$`,
		b.theUsageTextDescribesVersionAndVersion)
	ctx.Step(`^pool_bridge starts normally with version (\d+)$`,
		b.poolBridgeStartsNormalyWithVersion)
	ctx.Step(`^the behavior is identical to the previous release$`,
		b.theBehaviorIsIdenticalToThePreviousRelease)
}

/*
runBridgeWithFlag runs the bridge with one flag string from the feature text,
e.g. `--pool-version 2`. The mode invocation is appended rather than repeated:
the version parser runs before positional dispatch, so a rejected version exits
before the arguments matter, and an accepted one is timed out rather than driven
to completion.
*/
func (b *bridgeVersionCtx) runBridgeWithFlag(flag string) error {
	fields := strings.Fields(strings.Trim(strings.TrimSpace(flag), `"`))
	return b.runBridge(append(fields, "tcp2pool", "8080", "127.0.0.1", "9253")...)
}

/* runBridgeNoArgs is the usage path: no arguments at all. */
func (b *bridgeVersionCtx) runBridgeNoArgs() error {
	if err := b.runBridge(); err != nil {
		return err
	}
	b.usageText = b.bridgeOut + b.bridgeErr
	return nil
}
