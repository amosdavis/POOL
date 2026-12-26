package steps

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// PoolTestContext holds shared state across step definitions.
type PoolTestContext struct {
	ModuleLoaded  bool
	ListenerPort  uint16
	SessionIdx    int
	PoolFD        int
	LastError     error
	LastErrno     syscall.Errno
	BridgeProcess *os.Process
	ShimProcess   *os.Process
	ReceivedData  []byte
	RequiredSize  int
	StartTime     time.Time

	/* What the last send/recv step actually did, so the Then-steps can
	   assert on the outcome instead of on prose. */
	SendData    []byte
	SentPackets int
	RecvLen     int
	RecvBuf     []byte
	LastResult  int
}

// NewPoolTestContext creates a fresh test context.
func NewPoolTestContext() *PoolTestContext {
	return &PoolTestContext{
		SessionIdx: -1,
		PoolFD:     -1,
	}
}

// repoRoot walks up from the working directory to the directory holding linux/,
// and returns it. Walking up (rather than trying a fixed list) means the answer
// is right for any CWD: `go test` runs a package with CWD = the package
// directory, two levels down, while the godog CLI runs with CWD = tests/, one
// level down. Every relative path a step resolves has to go through here, or
// the suite passes under one runner and fails under the other — which is
// exactly how a step once came to report "missing file" for a file that was
// there.
func repoRoot() string {
	dir, err := os.Getwd()
	if err != nil {
		return ".."
	}
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(dir, "linux")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ".."
}

// repoPath joins the repository root with a relative path.
func repoPath(parts ...string) string {
	return filepath.Join(append([]string{repoRoot()}, parts...)...)
}

// repoReadFile reads a file given repo-root-relative path parts, resolving
// from either tests/ or tests/steps/ as the working directory (go test runs
// packages with CWD = package dir, so both layouts occur in practice).
//
// Line endings are normalised to LF. .gitattributes pins LF only for shell,
// Make and Go files; C sources are checked out native, so on a Windows box
// every one of them is CRLF. Assertions that slice a function body out with
// strings.Index(body, "\n}\n") then silently find nothing, which reads as a
// missing implementation rather than a platform artefact.
func repoReadFile(parts ...string) ([]byte, error) {
	return repoReadFileNL(repoPath(parts...))
}

// repoReadFileNL is repoReadFile for callers that hold a full path already.
// It does NOT re-anchor the path at the repo root: doing so turns an absolute
// input into "<root>\<root>\<rel>", which no longer resolves, and the failure
// then reads as a missing file rather than a doubled prefix.
func repoReadFileNL(full string) ([]byte, error) {
	data, err := os.ReadFile(full)
	if err != nil {
		return nil, err
	}
	return normaliseNewlines(data), nil
}

// repoReadRepoFile reads a repo-root-relative path (slash separated) with
// newline normalisation. This is the form the ipv6/version step files use,
// because they name files as "linux/pool.h" rather than building the path
// themselves.
func repoReadRepoFile(rel string) ([]byte, error) {
	return repoReadFile(strings.Split(rel, "/")...)
}

// normaliseNewlines rewrites CRLF and lone CR to LF.
func normaliseNewlines(data []byte) []byte {
	if !bytes.ContainsRune(data, '\r') {
		return data
	}
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		if data[i] == '\r' {
			if i+1 < len(data) && data[i+1] == '\n' {
				i++ // consumed the LF too
			}
			out = append(out, '\n')
			continue
		}
		out = append(out, data[i])
	}
	return out
}

// repoFile resolves a repo-root-relative path.
func repoFile(rel string) string {
	return repoPath(strings.Split(rel, "/")...)
}

// repoFileUp resolves a path relative to the tests/ directory, which holds the
// feature files and the Makefile that runs them. It exists for the things that
// live in tests/ itself, so they resolve from whichever CWD the runner uses.
func repoFileUp(rel string) string {
	p := []string{repoFile("tests")}
	p = append(p, strings.Split(rel, "/")...)
	return filepath.Join(p...)
}

// repoExe appends the platform's executable suffix and returns the first
// candidate that exists. It resolves from either layout, because a built
// binary is only found by an absolute-ish path that does not depend on the
// runner's CWD.
//
// On Windows the same tools are built into windows/ (windows/Makefile puts
// poolctl.exe, pool_bridge.exe, pool_vault.exe, pool_relay.exe and
// pool_test.exe there), so a bare name found nothing: exec.Command then
// searched $PATH, and `go test`'s CWD is tests/. relay.feature and
// vault.feature therefore failed 12 scenarios with "executable file not
// found in $PATH" for a binary that was built, in the tree, next door.
// windows/ is tried last so the in-tree Linux paths still win where both
// exist -- a host with a stale windows/*.exe should not shadow a fresh build.
//
// The bare name is tried first only when it can actually be resolved: on
// Windows exec.Command treats an argument containing a separator as a path and
// will not search $PATH, so putting a separator-bearing candidate ahead of a
// resolvable one turns "the tool is built and says Cannot open /dev/pool" into
// "fork/exec: The system cannot find the file specified". The latter says
// nothing about the code under test.
//
// $PATH is consulted in a SECOND pass, after every in-tree candidate. It used
// to be consulted inside the loop, so the first bare name that existed on $PATH
// won -- and an installed copy in `C:\Program Files\POOL` therefore shadowed
// every freshly built binary in the tree. Rebuilding pool_relay changed nothing
// and `pool_relay status` kept printing the old gate; the suite was asserting
// against yesterday's install. In-tree first, $PATH as the fallback, is the
// only order that makes `make && go test` mean what it says.
func repoExe(rel string) string {
	prefixed := []string{rel}
	bare := []string{filepath.Base(rel)}
	if runtime.GOOS == "windows" {
		dir, file := filepath.Split(rel)
		prefixed = append(prefixed, rel+".exe",
			filepath.Join("windows", dir+file+".exe"))
		bare = append(bare, file+".exe",
			filepath.Join("windows", file+".exe"))
	}

	/* Pass 1: anything built in this tree. */
	for _, group := range [][]string{prefixed, bare} {
		for _, c := range group {
			p := repoFile(c)
			if info, err := os.Stat(p); err == nil && !info.IsDir() {
				return p
			}
		}
	}

	/* Pass 2: an installed copy, only when the tree has none. */
	for _, group := range [][]string{prefixed, bare} {
		for _, c := range group {
			if len(c) > 0 && c[0] != '/' && !filepath.IsAbs(c) {
				if path, err := exec.LookPath(c); err == nil {
					return path
				}
			}
		}
	}

	// Nothing resolved: hand back the canonical in-tree path so the caller's
	// error names where the binary was expected to be.
	last := prefixed[len(prefixed)-1]
	if i := strings.LastIndexByte(last, '/'); i >= 0 {
		last = last[i+1:]
	}
	return repoFile(filepath.Join("windows", last))
}

// repoDir returns the first of the given repo-root-relative directories that
// exists, resolved the same way repoReadFile resolves from either tests/ or
// tests/steps/. It is for directories a program runs in or a test writes to,
// where repoReadFile's file read does not apply.
func repoDir(parts ...string) string {
	one := filepath.Join(append([]string{".."}, parts...)...)
	if info, err := os.Stat(one); err == nil && info.IsDir() {
		return one
	}
	return filepath.Join(append([]string{"..", ".."}, parts...)...)
}

// bridgeDir is the directory holding the built pool_bridge.
func bridgeDir() string { return repoDir("bridge") }

// RunCommand executes a shell command and returns combined output.
func RunCommand(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// RunCommandWithTimeout executes a command with a timeout.
func RunCommandWithTimeout(timeout time.Duration, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	done := make(chan error, 1)
	var out []byte

	go func() {
		var err error
		out, err = cmd.CombinedOutput()
		done <- err
	}()

	select {
	case err := <-done:
		return strings.TrimSpace(string(out)), err
	case <-time.After(timeout):
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
		return "", fmt.Errorf("command timed out after %v", timeout)
	}
}

/* pythonInterpreter returns a CPython 3 that actually runs, or "".
 *
 * The shim scenarios drive their echo server through `python3 -c`. On a
 * Microsoft Store host, `python3` resolves to the WindowsApps stub: exec'ing it
 * succeeds (Start returns nil), the stub prints "Python was not found" to
 * stderr and exits 9009, so the server never binds 8080 and the *next* step
 * fails with "connection refused" -- blaming the shim for a missing
 * interpreter. Probing with a trivial script and testing the exit status is
 * what tells the two apart.
 *
 * Both spellings are tried because they are the ones that exist on the two
 * hosts this suite runs on: `python3` on Linux and on a Store-equipped
 * Windows, `python` on a conventional Windows install. */
func pythonInterpreter() string {
	for _, name := range []string{"python3", "python"} {
		exe, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		out, err := exec.Command(exe, "-c", "import sys; sys.stdout.write(sys.version)").
			CombinedOutput()
		if err == nil && len(out) > 0 {
			return exe
		}
	}
	return ""
}

// IsModuleLoaded checks if pool.ko is loaded. It matches the module's own
// column in lsmod, not any line mentioning "pool": the header, pool_bridge
// and libpool_shim all contain that word too.
func IsModuleLoaded() bool {
	out, err := RunCommand("lsmod")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "pool" {
			return true
		}
	}
	return false
}

// LoadModule loads pool.ko.
//
// The path is resolved against the repo root rather than passed bare: `insmod
// pool.ko` only works when the CWD happens to be linux/, and go test runs the
// package with CWD = tests/. That made every pool.ko scenario fail on a
// "No such file" rather than on the module's behaviour.
//
// insmod's own stderr is carried in the error. It was being discarded, so the
// step said "failed to load pool.ko: exit status 1" 92 times across the Linux
// job without ever naming whether that was EPERM, an unknown symbol, or a
// vermagic mismatch -- three completely different problems with three
// different fixes.
func LoadModule() error {
	ko := repoFile("linux/pool.ko")
	if _, err := os.Stat(ko); err != nil {
		return fmt.Errorf("%s not found (run `make -C linux`): %w", ko, err)
	}
	// loopback_test links the two ends of a loopback session, which this
	// suite's one-process scenarios read their own sends back through
	// (linux/pool_session.c); without it a session's data reaches only
	// its peer, as it must for real traffic.
	out, err := RunCommand("insmod", ko, "loopback_test=1")
	if err != nil {
		// insmod says "Unknown symbol in module" but not which one; the
		// kernel names it in dmesg. Without that the step could not
		// distinguish a missing TPM from a missing crypto primitive from a
		// genuinely bad reference.
		if dm, derr := RunCommand("dmesg"); derr == nil && dm != "" {
			if tail := lastModuleLines(dm, 10); tail != "" {
				return fmt.Errorf("insmod %s: %w: %s\nkernel says: %s", ko, err, out, tail)
			}
		}
		if out != "" {
			return fmt.Errorf("insmod %s: %w: %s", ko, err, out)
		}
	}
	return err
}

// lastModuleLines returns the tail of dmesg output that mentions the module,
// which is where the symbol resolver reports what it could not find. Broadened
// past "pool" because the resolver's line is "pool: Unknown symbol X" but the
// surrounding context -- "disagrees about version of symbol", a failed crypto
// transform, a module-dependency error -- is what actually explains it.
func lastModuleLines(dmesg string, n int) string {
	var hits []string
	for _, line := range strings.Split(dmesg, "\n") {
		l := strings.ToLower(line)
		if strings.Contains(l, "pool") || strings.Contains(l, "unknown symbol") ||
			strings.Contains(l, "disagrees about") || strings.Contains(l, "module verification") {
			hits = append(hits, strings.TrimSpace(line))
		}
	}
	if len(hits) == 0 {
		return ""
	}
	if len(hits) > n {
		hits = hits[len(hits)-n:]
	}
	return strings.Join(hits, " | ")
}

// UnloadModule unloads pool.ko.
func UnloadModule() error {
	_, err := RunCommand("rmmod", "pool")
	return err
}

/*
 * moduleToolMissing reports whether a module command is absent from the host.
 *
 * exec.LookPath failing is a different fact from the command failing: "rmmod:
 * executable file not found in %PATH%" says nothing about pool.ko, on any OS.
 * This host has no rmmod, no WSL and no kernel to load a module into, so every
 * insmod/rmmod/dmesg/lsmod step reaches this branch. Naming it keeps the
 * failure a property of the runner rather than an unexplained red.
 */
func moduleToolMissing(name string) (string, bool) {
	if _, err := exec.LookPath(name); err == nil {
		return "", false
	}
	return fmt.Sprintf("%s is not on PATH, so this host cannot load or unload "+
		"pool.ko and the module's own behaviour is not observable here", name), true
}

// CheckDmesg searches dmesg for a pattern.
func CheckDmesg(pattern string) (bool, error) {
	out, err := RunCommand("dmesg")
	if err != nil {
		return false, err
	}
	return strings.Contains(out, pattern), nil
}

// ReadFile reads the contents of a file and returns it as a string.
func ReadFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// WaitForCondition polls a condition until it becomes true or times out.
func WaitForCondition(timeout time.Duration, interval time.Duration, condition func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return true
		}
		time.Sleep(interval)
	}
	return false
}
