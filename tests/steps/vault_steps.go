package steps

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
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
}

func (v *vaultCtx) aVaultServerIsServingDirectory(dir string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("cannot create serve directory: %w", err)
	}
	v.serveDir = dir

	v.serverCmd = exec.Command(repoExe("vault/pool_vault"), "serve", dir)
	if err := v.serverCmd.Start(); err != nil {
		return fmt.Errorf("failed to start vault server: %w", err)
	}
	time.Sleep(1 * time.Second)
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

	remotePath := "/incoming/test.dat"
	out, err := RunCommandWithTimeout(30*time.Second,
		repoExe("vault/pool_vault"), "push", "127.0.0.1", v.testFile, remotePath)
	v.cmdOutput = out
	v.LastError = err
	v.pushGate = noteVaultGate(out)
	if err != nil {
		v.cmdExitCode = 1
	}
	return nil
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
		return fmt.Errorf("push failed: %v\nOutput: %s", v.LastError, v.cmdOutput)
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
	v.pulledFile = filepath.Join(os.TempDir(), "pool_vault_pull_test.dat")
	out, err := RunCommandWithTimeout(30*time.Second,
		repoExe("vault/pool_vault"), "pull", "127.0.0.1", "/incoming/test.dat", v.pulledFile)
	v.cmdOutput = out
	v.LastError = err
	return nil
}

func (v *vaultCtx) thePullCompletesSuccessfully() error {
	if v.LastError != nil {
		return fmt.Errorf("pull failed: %v\nOutput: %s", v.LastError, v.cmdOutput)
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
	v.pulledFile = filepath.Join(os.TempDir(), "pool_vault_noexist.dat")
	out, err := RunCommandWithTimeout(10*time.Second,
		repoExe("vault/pool_vault"), "pull", "127.0.0.1", path, v.pulledFile)
	v.cmdOutput = out
	v.LastError = err
	return nil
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
	return v.iPushANByteTestFileToTheVaultServer(100)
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
