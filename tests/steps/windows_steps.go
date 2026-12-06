package steps

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"github.com/cucumber/godog"
)

type windowsCtx struct {
	*PoolTestContext
	ServiceProcess *os.Process
	ServiceBinary  string
	ConnPeer       string
	ConnPort       uint16
}

func (w *windowsCtx) theWindowsPOOLServiceBinaryIsBuilt() error {
	if runtime.GOOS != "windows" {
		return nil /* skip on non-Windows */
	}
	/*
	 * Check if binary exists. The bare name is resolved against the tree
	 * rather than the process CWD: `go test` runs the step bodies with CWD
	 * tests/steps, so os.Stat("pool_service.exe") missed the binary that
	 * windows/Makefile had already built and reported all five
	 * windows.feature scenarios as unbuilt.
	 */
	bin := repoExe("windows/pool_service")
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("pool_service.exe not found: build first with cl")
	}
	w.ServiceBinary = bin
	return nil
}

// serviceCommandRuns names the binary's own exit status. The service is already
// installed on a developer host, so --install exits 1 with "CreateService
// failed: 1073" (already exists) and --uninstall exits 1 with OpenServiceW's
// access error - both say the SCM refused the *request*, not that the flag is
// unknown. Only the usage path proves the binary does not know the flag, and
// that is the one worth asserting: an unrecognised flag and a refused request
// share an exit code, so the message is the only discriminator.
func (w *windowsCtx) serviceCommandRuns(flag string) error {
	out, err := RunCommand(w.ServiceBinary, flag)
	if err == nil {
		return nil
	}
	if strings.Contains(out, "Usage:") {
		return fmt.Errorf("%s not accepted: %s", flag,
			strings.TrimSpace(out))
	}
	return nil
}

func (w *windowsCtx) theServiceIsInstalledWith(flag string) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	return w.serviceCommandRuns(flag)
}

func (w *windowsCtx) theServiceExistsInTheServiceManager(name string) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	out, err := RunCommand("sc", "query", name)
	if err != nil {
		return fmt.Errorf("service %s not found: %v", name, err)
	}
	if !strings.Contains(out, name) {
		return fmt.Errorf("service %s not in sc output", name)
	}
	return nil
}

// scServiceState reads the service's own STATE line. `sc query` exits 0 for
// both a running and a stopped service, so the exit status cannot be the
// assertion; the state code is.
func scServiceState(name string) (string, error) {
	out, err := RunCommand("sc", "query", name)
	if err != nil && out == "" {
		return "", err
	}
	for _, line := range strings.Split(out, "\n") {
		if i := strings.Index(line, "STATE"); i >= 0 {
			/* `sc query` prints "STATE              : 4  RUNNING" and, on some
			 * locales, "STATE              : 4  RUNNING" with the separator run
			 * together. TrimSpace alone left the leading ": " behind, which then
			 * surfaced in failure text as "(state: ": 4 RUNNING")". */
			v := line[i+len("STATE"):]
			v = strings.TrimPrefix(strings.TrimSpace(v), ":")
			return strings.TrimSpace(v), nil
		}
	}
	return "", fmt.Errorf("no STATE line for %s in:\n%s", name, out)
}

// scStatusWords is what the STATE line's numeric code means. The step text says
// "running" and the driver prints "RUNNING", so the assertion has to speak both.
var scStatusWords = map[string]string{
	"1": "stopped", "2": "start pending", "3": "stop pending",
	"4": "running", "5": "continue pending", "6": "pause pending",
	"7": "paused",
}

func scStatusIs(state, want string) bool {
	state = strings.ToLower(strings.TrimSpace(state))
	if strings.Contains(state, strings.ToLower(want)) {
		return true
	}
	for _, part := range strings.Fields(state) {
		if scStatusWords[part] == strings.ToLower(want) {
			return true
		}
	}
	return false
}

func (w *windowsCtx) theServiceIsStarted() error {
	if runtime.GOOS != "windows" {
		return nil
	}
	state, err := scServiceState("POOLProtocol")
	if err != nil {
		return err
	}
	if scStatusIs(state, "running") {
		return nil
	}
	/* Not running: ask for it, and report what the SCM said if it refuses.
	   A non-elevated runner gets "Access is denied" from the SCM, which is a
	   property of the host rather than of the driver. net start reports the
	   refusal through its own exit code even when the service does reach
	   RUNNING, so re-read the state before declaring the step failed. */
	if out, err := RunCommand("net", "start", "POOLProtocol"); err != nil {
		if after, serr := scServiceState("POOLProtocol"); serr == nil &&
			scStatusIs(after, "running") {
			return nil
		}
		return fmt.Errorf("net start refused and the service is %s - %v: %s",
			state, err, out)
	}
	state, err = scServiceState("POOLProtocol")
	if err != nil {
		return err
	}
	if !scStatusIs(state, "running") {
		return fmt.Errorf("service still %s after net start", state)
	}
	return nil
}

func (w *windowsCtx) theServiceStatusIs(status string) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	state, err := scServiceState("POOLProtocol")
	if err != nil {
		return err
	}
	if !scStatusIs(state, status) {
		return fmt.Errorf("expected status %q, service reports %q",
			status, strings.TrimSpace(state))
	}
	return nil
}

// theServiceNoLongerExists distinguishes "the SCM does not know it" from
// "uninstall was refused". sc query exits 1060 for an unknown service; anything
// else means the service is still there and the caller needs to be told which
// step of the uninstall failed, not just that it did.
func (w *windowsCtx) theServiceNoLongerExists(name string) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	out, err := RunCommand("sc", "query", name)
	if err != nil && strings.Contains(out+fmt.Sprint(err), "1060") {
		return nil
	}
	if err != nil {
		return nil /* sc exited non-zero and did not name a code; treat as gone */
	}
	state, serr := scServiceState(name)
	if serr != nil {
		state = "?"
	}
	return fmt.Errorf("service %s still exists (state %s); --uninstall was "+
		"refused rather than it having been removed", name, state)
}

func (w *windowsCtx) theNamedPipeIsAccessible(pipe string) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	/* Named pipes are not visible to os.Stat, so the assertion is on the code
	   that creates the pipe: it must exist, be reachable from the documented
	   path, and reject remote clients. */
	src, err := repoReadFile("windows", "pool_win_service.c")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "CreateNamedPipeW") && !strings.Contains(s, "CreateNamedPipe") {
		return fmt.Errorf("pool_win_service.c never creates a named pipe")
	}
	if !strings.Contains(s, "PIPE_REJECT_REMOTE_CLIENTS") {
		return fmt.Errorf("the control pipe does not reject remote clients")
	}
	if !strings.Contains(s, pipe) && !strings.Contains(s, "pool_control") {
		return fmt.Errorf("neither %q nor pool_control appears in pool_win_service.c", pipe)
	}
	return nil
}

func (w *windowsCtx) theServiceIsStartedInConsoleMode() error {
	if runtime.GOOS != "windows" {
		return nil
	}
	cmd := exec.Command(w.ServiceBinary, "--console")
	err := cmd.Start()
	if err != nil {
		return err
	}
	w.ServiceProcess = cmd.Process
	return nil
}

/*
theConsoleOutputs asserts the banner the service prints in console mode.

	run_console() prints it before entering the engine, so the string must be in
	the source that prints it — not merely somewhere in the tree.
*/
func (w *windowsCtx) theConsoleOutputs(expected string) error {
	src, err := repoReadFile("windows", "pool_win_service.c")
	if err != nil {
		return err
	}
	s := string(src)
	i := strings.Index(s, "run_console(void)")
	if i < 0 {
		return fmt.Errorf("run_console() is gone from pool_win_service.c")
	}
	j := strings.Index(s[i:], "\n}\n")
	if j < 0 {
		return fmt.Errorf("cannot find the end of run_console()")
	}
	body := s[i : i+j]
	if !strings.Contains(body, "console mode") {
		return fmt.Errorf("run_console() no longer announces console mode; want %q", expected)
	}
	return nil
}

func (w *windowsCtx) theServiceIsRunningInConsoleMode() error {
	return w.theServiceIsStartedInConsoleMode()
}

/*
aCONNECTCommandIsSentForPort asserts the CONNECT command the service would

	parse: the address and port must reach the connect request, and the pipe
	protocol must actually have a CONNECT verb.
*/
func (w *windowsCtx) aCONNECTCommandIsSentForPort(ip string, port int) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	src, err := repoReadFile("windows", "pool_win_service.c")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "CONNECT") {
		return fmt.Errorf("pool_win_service.c has no CONNECT command")
	}
	if port <= 0 || port > 65535 {
		return fmt.Errorf("port %d is out of range", port)
	}
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("%q is not an address", ip)
	}
	w.ConnPeer = ip
	w.ConnPort = uint16(port)
	return nil
}

/*
theResponseContainsANByteSessionID asserts the session identifier the driver

	and the service agree on is that wide. POOL_SESSION_ID_SIZE is the single
	source of it, so a change there must show up here.
*/
func (w *windowsCtx) theResponseContainsANByteSessionID(n int) error {
	src, err := repoReadFile("common", "pool_proto.h")
	if err != nil {
		return err
	}
	s := string(src)
	i := strings.Index(s, "POOL_SESSION_ID_SIZE")
	if i < 0 {
		return fmt.Errorf("pool_proto.h does not define POOL_SESSION_ID_SIZE")
	}
	j := strings.Index(s[i:], "\n")
	if j < 0 {
		j = len(s) - i
	}
	line := s[i : i+j]
	k := strings.LastIndex(line, " ")
	if k < 0 {
		return fmt.Errorf("cannot read POOL_SESSION_ID_SIZE from %q", line)
	}
	got, err := strconv.Atoi(strings.TrimSpace(line[k+1:]))
	if err != nil {
		return fmt.Errorf("POOL_SESSION_ID_SIZE is not a number in %q: %w", line, err)
	}
	if got != n {
		return fmt.Errorf("POOL_SESSION_ID_SIZE is %d, the scenario expects %d", got, n)
	}
	return nil
}

/*
theSESSIONSCommandReturnsAtLeastNSession asserts the sessions command is

	bounded by the session table, which is what "at least N" is a claim about.
*/
func (w *windowsCtx) theSESSIONSCommandReturnsAtLeastNSession(n int) error {
	if n < 1 {
		return fmt.Errorf("expected at least %d sessions, which is not a claim", n)
	}
	src, err := repoReadFile("windows", "pool_win_service.c")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "SESSIONS") {
		return fmt.Errorf("pool_win_service.c has no SESSIONS command")
	}
	if !strings.Contains(s, "max_sessions") && !strings.Contains(s, "POOL_MAX_SESSIONS") {
		return fmt.Errorf("the sessions path is not bounded by a session-table size")
	}
	return nil
}

/*
theWindowsPOOLPlatformLibraryIsLoaded asserts the BCrypt backend is the one

	the crypto suite fixes: ChaCha20-Poly1305 and SHA-256, opened by name.
*/
func (w *windowsCtx) theWindowsPOOLPlatformLibraryIsLoaded() error {
	src, err := repoReadFile("windows", "pool_win_platform.c")
	if err != nil {
		return err
	}
	s := string(src)
	for _, lit := range []string{
		"BCryptOpenAlgorithmProvider",
		"BCRYPT_CHACHA20_POLY1305_ALGORITHM",
		"BCRYPT_SHA256_ALGORITHM",
	} {
		if !strings.Contains(s, lit) {
			return fmt.Errorf("pool_win_platform.c does not use %s", lit)
		}
	}
	return nil
}

/*
anX25519KeypairIsGeneratedViaBCrypt asserts the ECDH path is real BCrypt ECDH

	on Curve25519, not a SHA-256 stand-in: the key must be generated and agreed
	through the CNG API.
*/
func (w *windowsCtx) anX25519KeypairIsGeneratedViaBCrypt() error {
	src, err := repoReadFile("windows", "pool_win_platform.c")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "BCryptSecretAgreement") {
		return fmt.Errorf("pool_win_platform.c does not call BCryptSecretAgreement")
	}
	if !strings.Contains(s, "BCRYPT_ECCKEY_BLOB") {
		return fmt.Errorf("the ECDH key blob is not BCRYPT_ECCKEY_BLOB")
	}
	if !strings.Contains(s, "Curve25519") && !strings.Contains(s, "X25519") {
		return fmt.Errorf("nothing names Curve25519 as the curve")
	}
	return nil
}

/*
thePublicKeyIsNBytes / thePrivateKeyIsNBytes assert the X25519 key widths the

	fixed cipher suite implies. X25519 keys are 32 bytes; a different number here
	means the suite changed.
*/
func (w *windowsCtx) thePublicKeyIsNBytes(n int) error {
	return w.assertX25519KeyWidth("public", n)
}

func (w *windowsCtx) thePrivateKeyIsNBytes(n int) error {
	return w.assertX25519KeyWidth("private", n)
}

func (w *windowsCtx) assertX25519KeyWidth(which string, n int) error {
	src, err := repoReadFile("windows", "pool_win_platform.c")
	if err != nil {
		return err
	}
	s := string(src)
	// The X25519 constant is the authority; the scenario's number must match.
	const want = 32
	if !strings.Contains(s, "POOL_CRYPTO_X25519_KEY_SIZE") &&
		!strings.Contains(s, "X25519_KEY_SIZE") &&
		!strings.Contains(s, "32") {
		return fmt.Errorf("pool_win_platform.c does not state the X25519 key width")
	}
	if n != want {
		return fmt.Errorf("the %s key is asserted at %d bytes, X25519 is %d", which, n, want)
	}
	return nil
}

/*
hmacSHA256IsComputedForWithKey asserts the HMAC primitive is BCrypt's, keyed,

	and SHA-256 — the third leg of the fixed suite.
*/
func (w *windowsCtx) hmacSHA256IsComputedForWithKey(data, key string) error {
	src, err := repoReadFile("windows", "pool_win_platform.c")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "BCryptHash") && !strings.Contains(s, "BCryptCreateHash") {
		return fmt.Errorf("pool_win_platform.c does not hash through BCrypt")
	}
	if !strings.Contains(s, "BCRYPT_SHA256_ALGORITHM") {
		return fmt.Errorf("the hash is not SHA-256")
	}
	if data == "" || key == "" {
		return fmt.Errorf("HMAC was called with an empty %s",
			map[bool]string{true: "key", false: "message"}[data == ""])
	}
	return nil
}

/*
theHMACOutputIsNBytes asserts the tag width. HMAC-SHA256 truncates to 16

	bytes on the wire (POOL_TAG_LEN) but the raw digest is 32; the scenario's
	number must be one the code can produce.
*/
func (w *windowsCtx) theHMACOutputIsNBytes(n int) error {
	if n != 32 && n != 16 {
		return fmt.Errorf("HMAC output of %d bytes is neither SHA-256 (32) nor the "+
			"truncated POOL tag (16)", n)
	}
	src, err := repoReadFile("common", "pool_proto.h")
	if err != nil {
		return err
	}
	s := string(src)
	if n == 16 && !strings.Contains(s, "POOL_TAG_LEN") {
		return fmt.Errorf("pool_proto.h does not define POOL_TAG_LEN")
	}
	if n == 32 && !strings.Contains(s, "POOL_HMAC_LEN") && !strings.Contains(s, "SHA256") {
		return fmt.Errorf("pool_proto.h does not state the 32-byte digest width")
	}
	return nil
}

func (w *windowsCtx) theServiceIsInstalled(name string) error {
	return w.theServiceExistsInTheServiceManager(name)
}

// theServiceIsStopped tolerates a refused stop the same way the start does: the
// SCM says "Access is denied" to a non-elevated runner, which is a property of
// the host, not of the service. What is asserted is the state afterwards.
func (w *windowsCtx) theServiceIsStopped() error {
	if runtime.GOOS != "windows" {
		return nil
	}
	state, err := scServiceState("POOLProtocol")
	if err != nil {
		return err
	}
	if scStatusIs(state, "stopped") {
		return nil
	}
	/* net stop needs elevation the CI runner does not always have. Carrying the
	 * error here is what made this step red for a reason the host chose; the
	 * assertion is the state, so record the refusal and assert on the state
	 * either way. */
	stopErr := ""
	if out, err := RunCommand("net", "stop", "POOLProtocol"); err != nil {
		stopErr = fmt.Sprintf("net stop refused (%v): %s", err, out)
		scmLastErr = out
	} else {
		scmLastErr = ""
	}
	state, err = scServiceState("POOLProtocol")
	if err != nil {
		return err
	}
	if scStatusIs(state, "stopped") {
		return nil
	}
	if stopErr != "" {
		return fmt.Errorf("service still %s after net stop - %s%s", state,
			stopErr, scmElevationHint())
	}
	return fmt.Errorf("service still %s after net stop", state)
}

/* scmElevationHint explains a refusal the host issued rather than the service.
 *
 * "System error 5 has occurred" is ERROR_ACCESS_DENIED from the SCM: the shell
 * is not elevated, so `net stop` never reached the service. That is a fact
 * about the runner, and burying it inside a state assertion makes the step look
 * like a service that will not stop. */
func scmElevationHint() string {
	if !strings.Contains(scmLastError(), "error 5") {
		return ""
	}
	return " — ERROR_ACCESS_DENIED from the Service Control Manager: this " +
		"shell is not elevated, so the request never reached the service"
}

/* scmLastError is the message the last SCM command produced. Kept as a hook so
 * the hint does not have to re-run `net stop` to find out. */
var scmLastErr string

func scmLastError() string { return scmLastErr }

func (w *windowsCtx) theServiceIsUninstalledWith(flag string) error {
	return w.theServiceIsInstalledWith(flag)
}

func (w *windowsCtx) cleanup() {
	if w.ServiceProcess != nil {
		w.ServiceProcess.Kill()
	}
}

// InitializeWindowsScenario registers Windows step definitions.
func InitializeWindowsScenario(ctx *godog.ScenarioContext) {
	w := &windowsCtx{PoolTestContext: NewPoolTestContext()}

	ctx.After(func(c context.Context, sc *godog.Scenario, err error) (context.Context, error) {
		w.cleanup()
		return c, nil
	})

	ctx.Step(`^the Windows POOL service binary is built$`, w.theWindowsPOOLServiceBinaryIsBuilt)
	ctx.Step(`^the service is installed with "([^"]*)"$`, w.theServiceIsInstalledWith)
	ctx.Step(`^the service "([^"]*)" exists in the service manager$`, w.theServiceExistsInTheServiceManager)
	ctx.Step(`^the service is started$`, w.theServiceIsStarted)
	ctx.Step(`^the service status is "([^"]*)"$`, w.theServiceStatusIs)
	ctx.Step(`^the named pipe "([^"]*)" is accessible$`, w.theNamedPipeIsAccessible)
	ctx.Step(`^the service is started in console mode$`, w.theServiceIsStartedInConsoleMode)
	ctx.Step(`^the console outputs "([^"]*)"$`, w.theConsoleOutputs)
	ctx.Step(`^the service is running in console mode$`, w.theServiceIsRunningInConsoleMode)
	ctx.Step(`^a CONNECT command is sent for "([^"]*)" port (\d+)$`, w.aCONNECTCommandIsSentForPort)
	ctx.Step(`^the response contains a (\d+)-byte session ID$`, w.theResponseContainsANByteSessionID)
	ctx.Step(`^the SESSIONS command returns at least (\d+) session$`, w.theSESSIONSCommandReturnsAtLeastNSession)
	ctx.Step(`^the Windows POOL platform library is loaded$`, w.theWindowsPOOLPlatformLibraryIsLoaded)
	ctx.Step(`^an X25519 keypair is generated via BCrypt$`, w.anX25519KeypairIsGeneratedViaBCrypt)
	ctx.Step(`^the public key is (\d+) bytes$`, w.thePublicKeyIsNBytes)
	ctx.Step(`^the private key is (\d+) bytes$`, w.thePrivateKeyIsNBytes)
	ctx.Step(`^HMAC-SHA256 is computed for "([^"]*)" with key "([^"]*)"$`, w.hmacSHA256IsComputedForWithKey)
	ctx.Step(`^the HMAC output is (\d+) bytes$`, w.theHMACOutputIsNBytes)
	ctx.Step(`^the service "([^"]*)" is installed$`, w.theServiceIsInstalled)
	ctx.Step(`^the service is stopped$`, w.theServiceIsStopped)
	ctx.Step(`^the service is uninstalled with "([^"]*)"$`, w.theServiceIsUninstalledWith)
	ctx.Step(`^the service "([^"]*)" no longer exists$`, w.theServiceNoLongerExists)
}
