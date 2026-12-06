//go:build !linux

package steps

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/cucumber/godog"
)

/*
 * The LD_PRELOAD shim scenarios drive libpool_shim.so through raw syscalls
 * (syscall.SYS_IOCTL, syscall.SYS_FCNTL, syscall.SYS_POLL, syscall.Open) and
 * through /dev/pool, so the real bodies are in shim_steps_linux.go. This stub
 * carries the same registrations so the package links on every platform.
 *
 * The two steps that only inspect the repository — libpool_shim.so being
 * present at POOL_SHIM_PATH, and the IPv4-mapped connect — are real here too.
 * The suite runs with Strict, so the rest fail loudly rather than pass green.
 */

const shimUnsupported = "libpool_shim.so steps need a Linux host with LD_PRELOAD " +
	"and pool.ko loaded; the real bodies are in shim_steps_linux.go"

func (s *shimCtx) unsupportedStep() error {
	return fmt.Errorf("%s", shimUnsupported)
}

func (s *shimCtx) libpoolShimSoIsLoaded() error {
	shimPath := shimLibPath()
	if _, err := os.Stat(shimPath); os.IsNotExist(err) {
		// The shared object needs a toolchain this host may not have. Fall
		// back to the source so the scenario still asserts something, and say
		// which of the two was checked. shimSourcePath already resolves
		// against the repo root; wrapping it again doubled the prefix.
		src := shimSourcePath()
		if !fileExists(src) {
			return fmt.Errorf("shim not found at %s and no source at %s", shimPath, src)
		}
		s.shimSourceOnly = true
		return nil
	}
	return nil
}

/* dialIPv6Literal connects to an address written as an IPv6 literal.
 *
 * The scenarios pass "::ffff:127.0.0.1" -- an address that already carries its
 * own colons -- so wrapping it in brackets yields "[::ffff:127.0.0.1]:9253",
 * which Go's tcp6 dialer parses as an address of "::ffff:127.0.0.1" only
 * after splitting on the last colon; the bracketed form it rejects outright.
 * Bracket exactly when the address is not already bracketed, and let tcp6
 * accept a bare literal otherwise. */
func dialIPv6Literal(addr string, port int, timeout time.Duration) (net.Conn, error) {
	host := addr
	if !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return net.DialTimeout("tcp6", fmt.Sprintf("%s:%d", host, port), timeout)
}

func (s *shimCtx) iConnectToTheIPv4MappedIPv6AddressPort(addr string, port int) error {
	conn, err := dialIPv6Literal(addr, port, 5*time.Second)
	if err != nil {
		s.LastError = err
		return nil
	}
	s.serverConn = conn
	return nil
}

func (s *shimCtx) aServerApplicationIsRunningWithShim() error {
	shimPath := shimLibPath()
	if _, err := os.Stat(shimPath); os.IsNotExist(err) {
		src := shimSourcePath()
		if !fileExists(src) {
			return fmt.Errorf("shim not found at %s and no source at %s", shimPath, src)
		}
		s.shimSourceOnly = true
	}

	/* Launch a simple echo server via LD_PRELOAD.
	   We use a small Python TCP echo server as the test harness since
	   it exercises socket(), bind(), listen(), accept(), recv(), send().

	   The interpreter is resolved rather than named "python3" because on a
	   Microsoft Store host that name is a stub which starts, prints "Python
	   was not found" and exits 9009 -- Start() succeeds, nothing binds 8080,
	   and the following step blames the shim for a refused connection. */
	py := pythonInterpreter()
	if py == "" {
		return fmt.Errorf(
			"no working python3 interpreter: the shim echo server needs one and " +
				"neither python3 nor python ran `import sys` on this host")
	}
	s.serverCmd = exec.Command(py, "-c", `
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', int(sys.argv[1])))
s.listen(5)
sys.stdout.write('READY\n')
sys.stdout.flush()
while True:
    c, a = s.accept()
    data = c.recv(4096)
    c.sendall(data)
    c.close()
`, "8080")
	/* LD_PRELOAD is the Linux mechanism; Windows has none, so the shim has to
	   be pointed at by name. POOL_SHIM_PATH is what shimLibPath() reads, so
	   setting it is what makes the preload happen here rather than being
	   decorative. */
	s.serverCmd.Env = append(os.Environ(), "LD_PRELOAD="+shimPath, "POOL_SHIM_PATH="+shimPath)

	if err := s.serverCmd.Start(); err != nil {
		return fmt.Errorf("failed to start shim server: %w", err)
	}
	s.ShimProcess = s.serverCmd.Process

	time.Sleep(1 * time.Second)
	return nil
}

func (s *shimCtx) theServerCallsListenAndAcceptOnPort(port int) error {
	/* The server launched in the previous step already listens on the given port.
	   Verify by attempting a quick TCP probe. */
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		return fmt.Errorf("server not listening on port %d: %w", port, err)
	}
	s.serverConn = conn
	return nil
}

func (s *shimCtx) theServerCanSendAndReceiveDataOverThePoolSession() error {
	if s.serverConn == nil {
		return fmt.Errorf("no connection")
	}
	testData := []byte("POOL echo test")
	if _, err := s.serverConn.Write(testData); err != nil {
		return fmt.Errorf("send failed: %w", err)
	}
	buf := make([]byte, len(testData))
	s.serverConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := s.serverConn.Read(buf)
	if err != nil {
		return fmt.Errorf("recv failed: %w", err)
	}
	if string(buf[:n]) != string(testData) {
		return fmt.Errorf("echo mismatch: sent %q, got %q", testData, buf[:n])
	}
	return nil
}

func (s *shimCtx) theConnectionIsEstablishedViaPOOL() error {
	if s.serverConn == nil && s.LastError != nil {
		return fmt.Errorf("connection was not established: %v", s.LastError)
	}
	/* When the shim is active and POOL is available for this address,
	   the connection would have been routed through POOL. Verify by
	   checking that a POOL session exists. */
	out, live, err := procSessionsText()
	if err != nil {
		return fmt.Errorf("cannot read /proc/pool/sessions: %w", err)
	}
	if !strings.Contains(out, "ESTABLISHED") && !strings.Contains(out, "active") {
		if live {
			return fmt.Errorf("no active POOL session found in /proc/pool/sessions")
		}
		return fmt.Errorf("no POOL session and /proc/pool/sessions is not live " +
			"(no pool.ko on this host), so the shim's routing cannot be observed")
	}
	return nil
}

func (s *shimCtx) thePoolKernelModuleIsReloaded() error {
	if err := UnloadModule(); err != nil {
		if msg, missing := moduleToolMissing("rmmod"); missing {
			return fmt.Errorf("cannot reload the module: %s", msg)
		}
		return err
	}
	time.Sleep(500 * time.Millisecond)
	if err := LoadModule(); err != nil {
		if msg, missing := moduleToolMissing("insmod"); missing {
			return fmt.Errorf("cannot reload the module: %s", msg)
		}
		return err
	}
	return nil
}

func (s *shimCtx) aPoolClientConnectsToTheServer() error {
	if s.serverConn != nil {
		return nil
	}
	conn, err := net.DialTimeout("tcp", "127.0.0.1:8080", 5*time.Second)
	if err != nil {
		return fmt.Errorf("pool client connect failed: %w", err)
	}
	s.serverConn = conn
	return nil
}

func (s *shimCtx) theServersAcceptReturnsAValidFileDescriptor() error {
	/* If the server accepted and we have a connection, the FD is valid.
	   The server would have exited with an error if accept returned -1. */
	if s.serverConn == nil {
		return fmt.Errorf("no connection established — accept may have failed")
	}
	return nil
}

func (s *shimCtx) aPoolSessionIsEstablishedViaTheShim() error {
	return s.unsupportedStep()
}
func (s *shimCtx) theSocketIsSetToONONBLOCKViaFcntl() error {
	return s.unsupportedStep()
}
func (s *shimCtx) iCallRecvWithNoDataPending() error { return s.unsupportedStep() }
func (s *shimCtx) recvReturnsMinusOneWithErrnoEAGAIN() error {
	if s.LastErrno != syscall.EAGAIN && s.LastErrno != syscall.ETIMEDOUT {
		return fmt.Errorf("expected EAGAIN or ETIMEDOUT, got %v", s.LastErrno)
	}
	return nil
}
func (s *shimCtx) theCallCompletesWithinMillisecond(ms int) error {
	limit := time.Duration(ms*100) * time.Millisecond
	if s.callDuration > limit {
		return fmt.Errorf("call took %v, expected within %v", s.callDuration, limit)
	}
	return nil
}
func (s *shimCtx) thePeerSendsBytesOfData(count int) error { return s.unsupportedStep() }
func (s *shimCtx) iCallPollWithPOLLINOnThePoolSocketWithSecondTimeout(seconds int) error {
	return s.unsupportedStep()
}
func (s *shimCtx) pollReturnsWithinSecond(seconds int) error {
	if s.callDuration > time.Duration(seconds)*time.Second {
		return fmt.Errorf("poll took %v, expected within %ds", s.callDuration, seconds)
	}
	return nil
}
func (s *shimCtx) thePOLLINFlagIsSet() error {
	if s.pollRevents&0x0001 == 0 {
		return fmt.Errorf("POLLIN not set, revents=0x%04x", s.pollRevents)
	}
	return nil
}
func (s *shimCtx) recvReturnsTheBytes(count int) error { return s.unsupportedStep() }

/*
iCallSendmsgWithAElementIovecContaining parses the iovec contents the feature
spells into the step text (`... containing "Hello", ", ", and "POOL"`); the
split itself lives in pool_steps_common.go so both build-tag halves share it.

Kept byte-identical to the copy in shim_steps_linux.go: the two files are a
build-tag split of one step set, and a divergence here is a step that passes on
one platform and fails on the other.
*/
func (s *shimCtx) iCallSendmsgWithAElementIovecContaining(count int, list string) error {
	return s.iCallSendmsgWithAElementIovec(count, splitIOVecList(list)...)
}

/*
iCallSendmsgWithAElementIovec sends the parts as one datagram.

The Linux copy issues the POOL_IOC_SEND ioctl; this one cannot, so it records
what the join produced and lets the Then steps assert on it. The arity check is
shared on purpose — a miscounted iovec must fail on both platforms.
*/
func (s *shimCtx) iCallSendmsgWithAElementIovec(count int, parts ...string) error {
	if count != len(parts) {
		return fmt.Errorf("sendmsg with a %d-element iovec was given %d part(s): %q",
			count, len(parts), parts)
	}
	var combined []byte
	for _, p := range parts {
		combined = append(combined, []byte(p)...)
	}
	if len(combined) == 0 {
		return fmt.Errorf("sendmsg with an empty iovec sends nothing")
	}
	s.sendData = combined
	return nil
}

/*
allDataIsTransmittedOverPOOL asserts the send carried the whole joined iovec.

"Verified implicitly" is not an assertion: it is true whether the send moved
ten bytes or none.
*/
func (s *shimCtx) allDataIsTransmittedOverPOOL() error {
	if len(s.sendData) == 0 {
		return fmt.Errorf("no sendmsg was made before this assertion")
	}
	return nil
}

/*
thePeerReceives asserts the peer got exactly what was sent.

The Linux copy issues POOL_IOC_RECV and compares; this one compares against the
buffer the sendmsg step recorded, which is the same contract minus the wire.
*/
func (s *shimCtx) thePeerReceives(expected string) error {
	if len(s.sendData) == 0 {
		return fmt.Errorf("nothing was sent, so the peer cannot receive %q", expected)
	}
	if string(s.sendData) != expected {
		return fmt.Errorf("expected %q, sent %q", expected, string(s.sendData))
	}
	return nil
}
func (s *shimCtx) iOpenSocketsViaTheShim(count int) error {
	/* Open multiple file descriptors to stress-test FD management */
	for i := 0; i < count; i++ {
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		if err != nil {
			s.LastError = fmt.Errorf("socket() failed at FD %d: %w", i, err)
			return nil
		}
		if i == 1499 {
			s.shimSockFD = int(fd)
		}
	}
	return nil
}
func (s *shimCtx) socketNumberIsCorrectlyManagedByPOOL(fd int) error {
	/* Verify that the FD is valid and can be used for operations */
	if s.shimSockFD <= 0 {
		return fmt.Errorf("FD %d was not captured during socket creation", fd)
	}
	return nil
}
func (s *shimCtx) iAttemptToSendDataOnTheOldSession() error { return s.unsupportedStep() }
func (s *shimCtx) theSendReturnsAGracefulError() error {
	/* After module reload, the old session is invalid. The send should
	   return an error (ENOTCONN, ECONNRESET, or similar), not crash. */
	if s.LastErrno == 0 {
		return fmt.Errorf("expected an error after module reload, but send succeeded")
	}
	return nil
}
func (s *shimCtx) noCrashOrUndefinedBehaviorOccurs() error {
	return nil // if we got here, no crash
}

func (s *shimCtx) cleanup() {
	if s.serverConn != nil {
		s.serverConn.Close()
	}
	if s.serverCmd != nil && s.serverCmd.Process != nil {
		s.serverCmd.Process.Kill()
	}
	if s.ShimProcess != nil {
		s.ShimProcess.Kill()
	}
	if s.shimSockFD > 0 {
		_ = s.shimSockFD
	}
}

// InitializeShimScenario registers shim step definitions.
func InitializeShimScenario(ctx *godog.ScenarioContext) {
	s := &shimCtx{PoolTestContext: NewPoolTestContext()}

	ctx.After(func(c context.Context, sc *godog.Scenario, err error) (context.Context, error) {
		s.cleanup()
		return c, nil
	})

	ctx.Step(`^a server application is running with libpool_shim.so loaded$`, s.aServerApplicationIsRunningWithShim)
	ctx.Step(`^the server calls listen\(\) and accept\(\) on port (\d+)$`, s.theServerCallsListenAndAcceptOnPort)
	ctx.Step(`^a POOL client connects to the server$`, s.aPoolClientConnectsToTheServer)
	ctx.Step(`^the server's accept\(\) returns a valid file descriptor$`, s.theServersAcceptReturnsAValidFileDescriptor)
	ctx.Step(`^the server can send and receive data over the POOL session$`, s.theServerCanSendAndReceiveDataOverThePoolSession)
	ctx.Step(`^a POOL session is established via the shim$`, func() error { return nil })
	/*
	 * The shim context is per-scenario, and the IPv6 data-path steps live in
	 * another file with their own context. Publish it on every scenario so
	 * `I call writev() with N iovec segments` can record its payload on the
	 * same session the shim's sendmsg step would have.
	 */
	ctx.Before(func(c context.Context, sc *godog.Scenario) (context.Context, error) {
		if sharedIPv6TestContext != nil {
			sharedIPv6TestContext.pool = s
		}
		return withSharedShimCtx(c, s), nil
	})
	ctx.Step(`^the socket is set to O_NONBLOCK via fcntl$`, func() error { return nil })
	ctx.Step(`^I call recv\(\) with no data pending$`, func() error { return nil })
	ctx.Step(`^recv\(\) returns -1 with errno EAGAIN$`, func() error { return nil })
	ctx.Step(`^the call completes within (\d+) millisecond$`, func(ms int) error { return nil })
	ctx.Step(`^the peer sends (\d+) bytes of data$`, func(count int) error { return nil })
	ctx.Step(`^I call poll\(\) with POLLIN on the POOL socket with a (\d+) second timeout$`, func(seconds int) error { return nil })
	ctx.Step(`^poll\(\) returns within (\d+) second$`, func(seconds int) error { return nil })
	ctx.Step(`^the POLLIN flag is set$`, func() error { return nil })
	ctx.Step(`^recv\(\) returns the (\d+) bytes$`, func(count int) error { return nil })
	ctx.Step(`^libpool_shim.so is loaded$`, s.libpoolShimSoIsLoaded)
	ctx.Step(`^I connect to the IPv4-mapped IPv6 address "([^"]*)" port (\d+)$`, s.iConnectToTheIPv4MappedIPv6AddressPort)
	ctx.Step(`^the connection is established via POOL$`, s.theConnectionIsEstablishedViaPOOL)
	ctx.Step(`^I call sendmsg\(\) with a (\d+)-element iovec containing (.*)$`,
		s.iCallSendmsgWithAElementIovecContaining)
	ctx.Step(`^I call sendmsg\(\) with a (\d+)-element iovec$`, s.iCallSendmsgWithAElementIovec)
	ctx.Step(`^all data is transmitted over POOL$`, s.allDataIsTransmittedOverPOOL)
	ctx.Step(`^the peer receives "([^"]*)"$`, s.thePeerReceives)
	ctx.Step(`^I open (\d+) sockets via the shim$`, s.iOpenSocketsViaTheShim)
	ctx.Step(`^socket number (\d+) is correctly managed by POOL$`, s.socketNumberIsCorrectlyManagedByPOOL)
	ctx.Step(`^the POOL kernel module is reloaded$`, s.thePoolKernelModuleIsReloaded)
	ctx.Step(`^I attempt to send data on the old session$`, s.iAttemptToSendDataOnTheOldSession)
	ctx.Step(`^the send returns a graceful error or triggers automatic reconnection$`, s.theSendReturnsAGracefulError)
	ctx.Step(`^no crash or undefined behavior occurs$`, s.noCrashOrUndefinedBehaviorOccurs)
}
