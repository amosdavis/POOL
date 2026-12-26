package steps

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/cucumber/godog"
)

type vaultCtx struct {
	*PoolTestContext
	serveDir    string
	serverCmd   *exec.Cmd
	testFile    string
	pulledFile  string
	fileData    []byte
	cmdOutput   string
	cmdExitCode int

	/* Why the status command produced no usable output. See
	   theOutputIncludes: it is also the body relay.feature's three
	   `the output includes ...` steps land in. */
	statusRan         bool
	statusUnavailable string

	/* The gate the most recent push/serve/pull command stopped at, so a failed
	   expectation can name it instead of quoting the sha256 banner. See
	   thePushFailsWithAPermissionError. */
	pushGate vaultGate

	/* The POOL address the client names with --peer: this node's, since the
	   server runs here too. See vaultPeerAddr. */
	peerAddr string
	/* What the server printed, for the failure messages */
	serverOut *syncBuffer
	/* A server that is listening: its Wait runs in startVaultServer's
	   goroutine, which serverWait reports */
	serverProc *exec.Cmd
	serverWait chan error
}

/*
vaultOtherNode is a well-formed node address that is not this node's: a rule
naming it admits no session this node can make. Well-formed per
common/pool_ident.h (type 01, format 02, the zlib CRC-32 of bytes 0..27 in
28..31, big-endian), because pool_vault refuses a rule whose checksum fails as
a mistyped address before it serves anyone.
*/
func vaultOtherNode() string {
	a := make([]byte, 32)
	a[0], a[1] = 0x01, 0x02 // POOL_ADDR_TYPE_NODE, POOL_ADDR_FORMAT
	for i := 20; i < 28; i++ {
		a[i] = 0xee // a node id that no identity is derived to have
	}
	binary.BigEndian.PutUint32(a[28:], crc32.ChecksumIEEE(a[:28]))
	return hex.EncodeToString(a)
}

/*
vaultNodeAddr is the POOL address the loaded module proves, as
/proc/pool/status prints it ("Node address: <64 hex digits>").
*/
func vaultNodeAddr() (string, error) {
	b, err := os.ReadFile("/proc/pool/status")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "Node address: ") {
			continue
		}
		a := strings.TrimSpace(strings.TrimPrefix(line, "Node address: "))
		if _, err := hex.DecodeString(a); err != nil || len(a) != 64 {
			return "", fmt.Errorf("no node address: %q", a)
		}
		return a, nil
	}
	return "", fmt.Errorf("/proc/pool/status has no \"Node address:\" line")
}

/*
vaultPeerAddr is the address both ends of these scenarios use: the server
admits it and the client requires the server to prove it, and on one node
they are the same address. With no module loaded at all the commands stop at
their own /dev/pool gate whatever they are given, so "any" lets them reach
it; with the module loaded, an address that cannot be read is an error, not
a reason to fall back to "any".
*/
func (v *vaultCtx) vaultPeerAddr() (string, error) {
	if v.peerAddr != "" {
		return v.peerAddr, nil
	}
	a, err := vaultNodeAddr()
	if err != nil {
		if _, statErr := os.Stat("/dev/pool"); statErr == nil {
			return "", fmt.Errorf("cannot read this node's POOL address: %w", err)
		}
		a = "any"
	}
	v.peerAddr = a
	return a, nil
}

/*
startVaultServer runs pool_vault serve with the given rules and waits until it
listens, or until it exits and says why.
*/
func (v *vaultCtx) startVaultServer(dir string, rules ...string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("cannot create serve directory: %w", err)
	}
	v.serveDir = dir

	args := append([]string{"serve", dir}, rules...)
	v.serverOut = &syncBuffer{}
	v.serverCmd = exec.Command(repoExe("vault/pool_vault"), args...)
	v.serverCmd.Stdout = v.serverOut
	v.serverCmd.Stderr = v.serverOut
	if err := v.serverCmd.Start(); err != nil {
		return fmt.Errorf("failed to start vault server: %w", err)
	}
	exited := make(chan error, 1)
	cmd := v.serverCmd
	go func() { exited <- cmd.Wait() }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(v.serverOut.String(), "Listening on POOL port") {
			/* cleanup() kills it; Wait is already running here */
			v.serverCmd = nil
			v.serverWait = exited
			v.serverProc = cmd
			return nil
		}
		select {
		case err := <-exited:
			v.serverCmd = nil
			/* Exiting at the /dev/pool gate is the gate's failure, which the
			   push and pull that follow report; anything else is this step's */
			if strings.Contains(v.serverOut.String(), "Cannot open /dev/pool") {
				return nil
			}
			return fmt.Errorf("vault server exited (%v): %s", err, v.serverOut.String())
		case <-time.After(50 * time.Millisecond):
		}
	}
	return fmt.Errorf("vault server did not start listening within 5 s: %s",
		v.serverOut.String())
}

func (v *vaultCtx) aVaultServerIsServingDirectory(dir string) error {
	a, err := v.vaultPeerAddr()
	if err != nil {
		return err
	}
	return v.startVaultServer(dir, "--allow", a)
}

/* aVaultServerServingOnlyAnotherNode admits a node address that is not this
 * node's, so this node's sessions are refused. */
func (v *vaultCtx) aVaultServerServingOnlyAnotherNode(dir string) error {
	if _, err := v.vaultPeerAddr(); err != nil {
		return err
	}
	return v.startVaultServer(dir, "--allow", vaultOtherNode())
}

/* aVaultServerServingReadOnlyToThisNode admits this node to pull only. */
func (v *vaultCtx) aVaultServerServingReadOnlyToThisNode(dir string) error {
	a, err := v.vaultPeerAddr()
	if err != nil {
		return err
	}
	return v.startVaultServer(dir, "--allow-read", a)
}

/* theServeDirectoryHoldsAFile seeds a file a pull can fetch. */
func (v *vaultCtx) theServeDirectoryHoldsAFile(size int, name string) error {
	if v.serveDir == "" {
		return fmt.Errorf("no vault serve directory: the scenario set none")
	}
	v.fileData = make([]byte, size)
	rand.Read(v.fileData)
	p := filepath.Join(v.serveDir, strings.TrimLeft(name, "/"))
	if err := os.WriteFile(p, v.fileData, 0644); err != nil {
		return fmt.Errorf("cannot seed %s: %w", p, err)
	}
	return nil
}

/* iStartAVaultServerWithNoAllowRule runs serve with no rule; it should
 * refuse to start. */
func (v *vaultCtx) iStartAVaultServerWithNoAllowRule(dir string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("cannot create serve directory: %w", err)
	}
	v.serveDir = dir
	out, err := RunCommandWithTimeout(10*time.Second,
		repoExe("vault/pool_vault"), "serve", dir)
	v.cmdOutput = out
	v.LastError = err
	v.pushGate = noteVaultGate(out)
	return nil
}

func (v *vaultCtx) theVaultServerRefusesToServeNobody() error {
	if v.LastError == nil {
		return fmt.Errorf("serve with no allow rule should exit with an error; it exited 0: %s",
			v.cmdOutput)
	}
	if !strings.Contains(v.cmdOutput, "no peer is allowed") ||
		!strings.Contains(v.cmdOutput, "--allow") {
		return fmt.Errorf("serve should say no peer is allowed and name --allow, got: %s",
			v.cmdOutput)
	}
	return nil
}

func (v *vaultCtx) thePushFailsBecauseTheServerEndedTheSession() error {
	if v.LastError == nil {
		return fmt.Errorf("expected the push to fail, but it succeeded: %s", v.cmdOutput)
	}
	if gate := v.pushGate.whyNotBlocked(); v.pushGate.gate != "" {
		return fmt.Errorf("expected the server to end the session, but the command "+
			"never reached it: %s", gate)
	}
	if !strings.Contains(v.cmdOutput, "The server ended the session") {
		return fmt.Errorf("expected the push to report that the server ended the "+
			"session, got: %s\nServer: %s", v.cmdOutput, v.serverLog())
	}
	if !strings.Contains(v.serverLog(), "no rule allows it") {
		return fmt.Errorf("expected the server to log the refusal, got: %s", v.serverLog())
	}
	return nil
}

func (v *vaultCtx) iPullAFileFromTheVaultServer(name string) error {
	return v.pull(name, filepath.Join(os.TempDir(), "pool_vault_pull_test.dat"), 30*time.Second)
}

/* serverLog is what the server printed so far, or a note that none ran. */
func (v *vaultCtx) serverLog() string {
	if v.serverOut == nil {
		return "(no vault server in this scenario)"
	}
	return v.serverOut.String()
}

/* push and pull run the client the way an operator would: naming the
 * address the server must prove. */
func (v *vaultCtx) push(local, remote string) error {
	a, err := v.vaultPeerAddr()
	if err != nil {
		return err
	}
	out, err := RunCommandWithTimeout(30*time.Second,
		repoExe("vault/pool_vault"), "push", "--peer", a, "127.0.0.1", local, remote)
	v.cmdOutput = out
	v.LastError = err
	v.pushGate = noteVaultGate(out)
	if err != nil {
		v.cmdExitCode = 1
	}
	return nil
}

func (v *vaultCtx) pull(remote, local string, timeout time.Duration) error {
	a, err := v.vaultPeerAddr()
	if err != nil {
		return err
	}
	v.pulledFile = local
	out, err := RunCommandWithTimeout(timeout,
		repoExe("vault/pool_vault"), "pull", "--peer", a, "127.0.0.1", remote, local)
	v.cmdOutput = out
	v.LastError = err
	return nil
}

func (v *vaultCtx) iPushANByteTestFileToTheVaultServer(size int) error {
	v.fileData = make([]byte, size)
	if size > 0 {
		rand.Read(v.fileData)
	}

	v.testFile = filepath.Join(os.TempDir(), "pool_vault_push_test.dat")
	if err := os.WriteFile(v.testFile, v.fileData, 0644); err != nil {
		return fmt.Errorf("cannot write test file: %w", err)
	}

	return v.push(v.testFile, "/incoming/test.dat")
}

func (v *vaultCtx) thePushCompletesSuccessfully() error {
	if v.LastError != nil {
		/* Name the gate when there is one. "push failed: exit status 1" says
		   nothing about whether the transfer broke or the command never
		   started; pool_vault gates push on pool_dev_open(), so on a host with
		   no pool.ko the exit is the gate's. */
		if gate := v.pushGate.whyNotBlocked(); v.pushGate.gate != "" {
			return fmt.Errorf("push failed: %v — %s\nOutput: %s",
				v.LastError, gate, v.cmdOutput)
		}
		return fmt.Errorf("push failed: %v\nOutput: %s\nServer: %s",
			v.LastError, v.cmdOutput, v.serverLog())
	}
	return nil
}

func (v *vaultCtx) theFileExistsOnTheVaultServerAtTheExpectedPath() error {
	expected := filepath.Join(v.serveDir, "incoming", "test.dat")
	if _, err := os.Stat(expected); os.IsNotExist(err) {
		return fmt.Errorf("file not found at %s", expected)
	}
	return nil
}

func (v *vaultCtx) iPullTheFileBackFromTheVaultServer() error {
	return v.pull("/incoming/test.dat",
		filepath.Join(os.TempDir(), "pool_vault_pull_test.dat"), 30*time.Second)
}

func (v *vaultCtx) thePullCompletesSuccessfully() error {
	if v.LastError != nil {
		return fmt.Errorf("pull failed: %v\nOutput: %s\nServer: %s",
			v.LastError, v.cmdOutput, v.serverLog())
	}
	return nil
}

func (v *vaultCtx) thePulledFileMatchesTheOriginalByteForByte() error {
	pulled, err := os.ReadFile(v.pulledFile)
	if err != nil {
		return fmt.Errorf("cannot read pulled file: %w", err)
	}
	if !bytes.Equal(pulled, v.fileData) {
		return fmt.Errorf("pulled file differs: expected %d bytes, got %d bytes",
			len(v.fileData), len(pulled))
	}
	return nil
}

func (v *vaultCtx) iAttemptToPullANonexistentFile(path string) error {
	return v.pull(path, filepath.Join(os.TempDir(), "pool_vault_noexist.dat"),
		10*time.Second)
}

func (v *vaultCtx) thePullFailsWithAnErrorMessage() error {
	if v.LastError == nil {
		return fmt.Errorf("expected pull to fail, but it succeeded")
	}
	return nil
}

func (v *vaultCtx) noPartialFileIsCreatedLocally() error {
	if _, err := os.Stat(v.pulledFile); err == nil {
		info, _ := os.Stat(v.pulledFile)
		if info.Size() > 0 {
			return fmt.Errorf("partial file exists at %s (%d bytes)", v.pulledFile, info.Size())
		}
	}
	return nil
}

/* theVaultServeDirectoryIsReadOnly makes the serve directory refuse writes.
 *
 * POSIX mode bits do the job on Linux: 0555 on a directory stops open(O_CREAT)
 * inside it, and cmd_serve answers that with VAULT_CMD_ERR
 * (vault/pool_vault.c:739).
 *
 * Windows does not read the mode bits at all, and its own read-only attribute
 * is not a substitute either: the attribute blocks opening an existing file for
 * write, but a *directory* carrying it still accepts a create inside it — both
 * measured on this host, against os.Chmod(0555), against CreateFile. Nothing
 * the step can set on the directory alone reproduces EACCES there, so the
 * attribute bit is set anyway: it costs nothing, it is the platform's own
 * spelling, and it keeps the intent readable.
 *
 * The chmod is kept because cleanup() restores 0755 and RemoveAll then needs
 * the attribute cleared too.
 *
 * A missing serve directory is an error rather than a silent pass: the step is
 * about a directory that exists and refuses, and MkdirAll in
 * aVaultServerIsServingDirectory is what guarantees one. */
func (v *vaultCtx) theVaultServeDirectoryIsReadOnly() error {
	if v.serveDir == "" {
		return fmt.Errorf("no vault serve directory: the scenario set none")
	}
	if info, err := os.Stat(v.serveDir); err != nil {
		return fmt.Errorf("stat serve directory %s: %w", v.serveDir, err)
	} else if !info.IsDir() {
		return fmt.Errorf("serve directory %s is not a directory", v.serveDir)
	}
	if err := os.Chmod(v.serveDir, 0o555); err != nil {
		return fmt.Errorf("chmod %s: %w", v.serveDir, err)
	}
	return setReadOnlyBit(v.serveDir)
}

func (v *vaultCtx) iAttemptToPushAFileToTheVaultServer() error {
	/* A refused attempt: the payload does not matter, and routing it through
	   iPushANByteTestFileToTheVaultServer would overwrite v.fileData -- the
	   seeded file a later pull in the same scenario (4.9 pulls /shared.dat
	   and compares byte-for-byte) is measured against. Give the attempt its
	   own payload and leave v.fileData alone. */
	data := make([]byte, 100)
	rand.Read(data)
	p := filepath.Join(os.TempDir(), "pool_vault_attempt_test.dat")
	if err := os.WriteFile(p, data, 0644); err != nil {
		return fmt.Errorf("cannot write attempt file: %w", err)
	}
	return v.push(p, "/incoming/test.dat")
}

func (v *vaultCtx) thePushFailsWithAPermissionError() error {
	if v.LastError == nil {
		return fmt.Errorf("expected push to fail with permission error, but it succeeded")
	}
	if strings.Contains(v.cmdOutput, "ermission") ||
		strings.Contains(v.cmdOutput, "denied") ||
		strings.Contains(v.cmdOutput, "ERR") {
		return nil
	}
	/* The step failed for a different reason than the one it is about. On this
	   host `push` exits 1 at pool_connect() because there is no /dev/pool, so
	   the read-only serve directory is never reached — and a step that reports
	   "expected permission error" while showing the sha256 banner names neither
	   the gate nor the expectation. Say which gate the command stopped at. */
	/*
	 * A refusal the step cannot observe is worth naming as such, but only when
	 * the refusal is the last thing that stopped the command. On this host
	 * push exits 1 at pool_dev_open() before it ever reaches the serve
	 * directory, so the read-only bit had no chance to matter and the
	 * expectation is untestable rather than contradicted. Say both.
	 */
	if gate := v.pushGate.whyNotBlocked(); v.pushGate.gate != "" {
		return fmt.Errorf("expected permission error, but the command never reached "+
			"the serve directory: %s", gate)
	}
	return fmt.Errorf("expected permission error, got: %s", v.pushGate.whyNotBlocked())
}

/* vaultGateReason records why the most recent vault command exited, when it
 * exited at a gate rather than doing its own work. See noteVaultGate. */
type gateNote struct {
	gate   string
	output string
}

/* whyNotBlocked names the gate, or falls back to the command's own output. */
func (g gateNote) whyNotBlocked() string {
	if g.gate != "" {
		return g.gate
	}
	if g.output != "" {
		return g.output
	}
	return "the command produced no output"
}

/* type vaultGate is the vault command's equivalent of gateNote: it records the
 * gate the command stopped at, so a failed expectation can name it. Both tools
 * gate on pool_dev_open(), so the wording differs only in the tool's name. */
type vaultGate = gateNote

/* noteVaultGate records the gate that blocked a vault command, if any. */
func noteVaultGate(out string) vaultGate {
	if strings.Contains(out, "Cannot open /dev/pool") {
		return vaultGate{
			gate: "pool_vault exited at the pool_dev_open() gate " +
				"(no /dev/pool on this host), before reaching the serve " +
				"directory",
			output: out,
		}
	}
	return vaultGate{output: out}
}

/* noteRelayGate records the gate that blocked a relay command, if any. */
func noteRelayGate(out string) gateNote {
	if strings.Contains(out, "Cannot open /dev/pool") {
		return gateNote{
			gate: "pool_relay exited at the pool_dev_open() gate " +
				"(no /dev/pool on this host); only `status` runs without " +
				"the device",
			output: out,
		}
	}
	return gateNote{output: out}
}

func (v *vaultCtx) thePulledFileIsEmpty() error {
	info, err := os.Stat(v.pulledFile)
	if err != nil {
		return fmt.Errorf("cannot stat pulled file: %w", err)
	}
	if info.Size() != 0 {
		return fmt.Errorf("expected empty file, got %d bytes", info.Size())
	}
	return nil
}

func (v *vaultCtx) iRunPoolVaultStatus() error {
	out, err := RunCommandWithTimeout(5*time.Second, repoExe("vault/pool_vault"), "status")
	v.cmdOutput = out
	v.LastError = err
	if err != nil {
		/* Record why the buffer is empty or short, so theOutputIncludes can
		   name the cause instead of reporting an empty "got:". */
		v.statusRan = true
		v.statusUnavailable = fmt.Sprintf(
			"pool_vault status exited with %v and printed: %s", err, out)
	}
	return nil
}

func (v *vaultCtx) theOutputIncludes(expected string) error {
	/*
	 * Prefer the relay's recorded output whenever this body is serving a relay
	 * scenario.
	 *
	 * godog takes the FIRST registered match, and vault registers this regex
	 * before relay does — so relay.feature:64-66 land here with vault's
	 * (empty) buffer. Registering relay's copy last does not help: the scan is
	 * order-independent. The delegation therefore has to live in this body.
	 *
	 * The test is "has a relay step run in this scenario", not "is the buffer
	 * empty": a vault scenario never populates lastRelayCtx, so a relay
	 * scenario is exactly one where it did.
	 */
	if lastRelayCtx != nil && lastRelayCtx.sawRelayStep() {
		if strings.Contains(lastRelayCtx.cmdOutput, expected) {
			return nil
		}
		if lastRelayCtx.relayStatusIsUnavailable() {
			return fmt.Errorf("expected output to contain %q: %s",
				expected, lastRelayCtx.relayStatusReason())
		}
		return fmt.Errorf("expected output to contain %q, got: %s",
			expected, lastRelayCtx.cmdOutput)
	}

	if !strings.Contains(v.cmdOutput, expected) {
		if v.cmdOutput == "" {
			if lastRelayCtx != nil && lastRelayCtx.relayStatusIsUnavailable() {
				return fmt.Errorf("expected output to contain %q: %s",
					expected, lastRelayCtx.relayStatusReason())
			}
			if v.statusRan && v.statusUnavailable != "" {
				return fmt.Errorf("expected output to contain %q: %s",
					expected, v.statusUnavailable)
			}
		}
		return fmt.Errorf("expected output to contain %q, got: %s", expected, v.cmdOutput)
	}
	return nil
}

func (v *vaultCtx) cleanup() {
	if v.serverCmd != nil && v.serverCmd.Process != nil {
		v.serverCmd.Process.Kill()
		_ = v.serverCmd.Wait()
		v.serverCmd = nil
	}
	if v.serverProc != nil && v.serverProc.Process != nil {
		v.serverProc.Process.Kill()
		<-v.serverWait
		v.serverProc = nil
		v.serverWait = nil
	}
	v.serverOut = nil
	v.peerAddr = ""
	if v.testFile != "" {
		os.Remove(v.testFile)
	}
	if v.pulledFile != "" {
		os.Remove(v.pulledFile)
	}
	if v.serveDir != "" {
		os.Chmod(v.serveDir, 0755)
		os.RemoveAll(v.serveDir)
	}
}

// InitializeVaultScenario registers vault step definitions.
func InitializeVaultScenario(ctx *godog.ScenarioContext) {
	v := &vaultCtx{PoolTestContext: NewPoolTestContext()}

	ctx.After(func(c context.Context, sc *godog.Scenario, err error) (context.Context, error) {
		v.cleanup()
		return c, nil
	})

	ctx.Step(`^a vault server is serving directory "([^"]*)"$`, v.aVaultServerIsServingDirectory)
	ctx.Step(`^a vault server is serving directory "([^"]*)" to another node only$`, v.aVaultServerServingOnlyAnotherNode)
	ctx.Step(`^a vault server is serving directory "([^"]*)" read-only to this node$`, v.aVaultServerServingReadOnlyToThisNode)
	ctx.Step(`^the serve directory holds a (\d+)-byte file "([^"]*)"$`, v.theServeDirectoryHoldsAFile)
	ctx.Step(`^I start a vault server on directory "([^"]*)" with no allow rule$`, v.iStartAVaultServerWithNoAllowRule)
	ctx.Step(`^the vault server refuses to start because no peer is allowed$`, v.theVaultServerRefusesToServeNobody)
	ctx.Step(`^the push fails because the server ended the session$`, v.thePushFailsBecauseTheServerEndedTheSession)
	ctx.Step(`^I pull "([^"]*)" from the vault server$`, v.iPullAFileFromTheVaultServer)
	ctx.Step(`^I push a (\d+)-byte test file to the vault server$`, v.iPushANByteTestFileToTheVaultServer)
	ctx.Step(`^the push completes successfully$`, v.thePushCompletesSuccessfully)
	ctx.Step(`^the file exists on the vault server at the expected path$`, v.theFileExistsOnTheVaultServerAtTheExpectedPath)
	ctx.Step(`^I pull the file back from the vault server$`, v.iPullTheFileBackFromTheVaultServer)
	ctx.Step(`^the pull completes successfully$`, v.thePullCompletesSuccessfully)
	ctx.Step(`^the pulled file matches the original byte-for-byte$`, v.thePulledFileMatchesTheOriginalByteForByte)
	ctx.Step(`^I attempt to pull a nonexistent file "([^"]*)"$`, v.iAttemptToPullANonexistentFile)
	ctx.Step(`^the pull fails with an error message$`, v.thePullFailsWithAnErrorMessage)
	ctx.Step(`^no partial file is created locally$`, v.noPartialFileIsCreatedLocally)
	ctx.Step(`^the vault serve directory is read-only$`, v.theVaultServeDirectoryIsReadOnly)
	ctx.Step(`^I attempt to push a file to the vault server$`, v.iAttemptToPushAFileToTheVaultServer)
	ctx.Step(`^the push fails with a permission error$`, v.thePushFailsWithAPermissionError)
	ctx.Step(`^the pulled file is empty$`, v.thePulledFileIsEmpty)
	ctx.Step(`^I run pool_vault status$`, v.iRunPoolVaultStatus)
	ctx.Step(`^the output includes "([^"]*)"$`, v.theOutputIncludes)
}
