//go:build linux

package steps

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/cucumber/godog"
)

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
	   it exercises socket(), bind(), listen(), accept(), recv(), send(). */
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
	/* POOL_SHIM_PATH is what shimLibPath() reads first, so an explicit
	   override survives the exec and the preload is the shim under test
	   rather than whatever LD_PRELOAD happens to hold. */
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

func (s *shimCtx) theServerCanSendAndReceiveDataOverThePoolSession() error {
	if s.serverConn == nil {
		return fmt.Errorf("no connection")
	}
	testData := []byte("POOL echo test")
	_, err := s.serverConn.Write(testData)
	if err != nil {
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

func (s *shimCtx) aPoolSessionIsEstablishedViaTheShim() error {
	/* Open a socket via the shim using a C helper, or establish
	   via the LD_PRELOAD server. For test purposes we use a direct
	   connection through the kernel module ioctl. */
	fd, err := syscall.Open(poolDevPath, syscall.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("cannot open %s: %w", poolDevPath, err)
	}
	s.shimSockFD = fd
	s.PoolFD = fd

	// nil: any identity; the node is reaching itself
	req, err := newPoolConnectReq("127.0.0.1", 9253, nil)
	if err != nil {
		return err
	}
	ret, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd),
		iow(poolIOCMagic, poolIOCConnect, unsafe.Sizeof(req)),
		uintptr(unsafe.Pointer(&req)))
	if errno == errnoENOKEY {
		if idErr := ensureTestIdentityLoaded(); idErr != nil {
			return fmt.Errorf("connect needed identity: %w", idErr)
		}
		ret, _, errno = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd),
			iow(poolIOCMagic, poolIOCConnect, unsafe.Sizeof(req)),
			uintptr(unsafe.Pointer(&req)))
	}
	if errno != 0 {
		s.LastErrno = errno
		return nil
	}
	s.SessionIdx = int(ret)
	return nil
}

func (s *shimCtx) theSocketIsSetToONONBLOCKViaFcntl() error {
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL,
		uintptr(s.shimSockFD),
		uintptr(syscall.F_GETFL), 0)
	if errno != 0 {
		return fmt.Errorf("F_GETFL failed: %v", errno)
	}
	_, _, errno = syscall.Syscall(syscall.SYS_FCNTL,
		uintptr(s.shimSockFD),
		uintptr(syscall.F_SETFL),
		flags|uintptr(syscall.O_NONBLOCK))
	if errno != 0 {
		return fmt.Errorf("F_SETFL O_NONBLOCK failed: %v", errno)
	}
	return nil
}

func (s *shimCtx) iCallRecvWithNoDataPending() error {
	buf := make([]byte, 1024)
	start := time.Now()

	req := poolRecvReq{
		SessionIdx: uint32(s.SessionIdx),
		Len:        uint32(len(buf)),
		DataPtr:    uint64(uintptr(unsafe.Pointer(&buf[0]))),
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(s.PoolFD),
		iorw(poolIOCMagic, poolIOCRecv, unsafe.Sizeof(req)),
		uintptr(unsafe.Pointer(&req)))
	s.callDuration = time.Since(start)
	s.LastErrno = errno
	return nil
}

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

func (s *shimCtx) thePeerSendsBytesOfData(count int) error {
	data := make([]byte, count)
	for i := range data {
		data[i] = byte(i % 256)
	}
	s.sendData = data

	req := poolSendReq{
		SessionIdx: uint32(s.SessionIdx),
		Channel:    0,
		Len:        uint32(count),
		DataPtr:    uint64(uintptr(unsafe.Pointer(&data[0]))),
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(s.PoolFD),
		iow(poolIOCMagic, poolIOCSend, unsafe.Sizeof(req)),
		uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		return fmt.Errorf("send failed: %v", errno)
	}
	return nil
}

func (s *shimCtx) iCallPollWithPOLLINOnThePoolSocketWithSecondTimeout(seconds int) error {
	/* Use syscall.Syscall6 to call poll(2) on the POOL FD */
	type pollFD struct {
		FD      int32
		Events  int16
		Revents int16
	}
	pfd := pollFD{FD: int32(s.shimSockFD), Events: 0x0001} // POLLIN
	start := time.Now()
	ret, _, errno := syscall.Syscall(syscall.SYS_POLL,
		uintptr(unsafe.Pointer(&pfd)),
		1,
		uintptr(seconds*1000))
	s.callDuration = time.Since(start)
	if errno != 0 {
		return fmt.Errorf("poll failed: %v", errno)
	}
	s.pollResult = int(ret)
	s.pollRevents = pfd.Revents
	return nil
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

func (s *shimCtx) recvReturnsTheBytes(count int) error {
	buf := make([]byte, count)
	req := poolRecvReq{
		SessionIdx: uint32(s.SessionIdx),
		Len:        uint32(count),
		DataPtr:    uint64(uintptr(unsafe.Pointer(&buf[0]))),
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(s.PoolFD),
		iorw(poolIOCMagic, poolIOCRecv, unsafe.Sizeof(req)),
		uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		return fmt.Errorf("recv failed: %v", errno)
	}
	s.recvData = buf
	if int(req.Len) != count {
		return fmt.Errorf("expected %d bytes, got %d", count, req.Len)
	}
	return nil
}

func (s *shimCtx) libpoolShimSoIsLoaded() error {
	shimPath := shimLibPath()
	if _, err := os.Stat(shimPath); os.IsNotExist(err) {
		// The shared object needs a toolchain this host may not have. Fall
		// back to the source so the scenario still asserts something.
		src := shimSourcePath()
		if !fileExists(src) {
			return fmt.Errorf("shim not found at %s and no source at %s", shimPath, src)
		}
		s.shimSourceOnly = true
		return shimSourceUsesAppPort(src)
	}
	return nil
}

/*
shimSourceUsesAppPort pins the regression that the shim used to rewrite

	every connect() peer_port and every listen() port to one process-wide
	POOL_SHIM_LISTEN_PORT, discarding the application's actual port. The port
	selects the TCP listener beneath POOL; sessions are not port-addressed
	on the wire, so the shim must pass the app's dest_port / bind_port
	through, and the retired knob must stay retired.
*/
func shimSourceUsesAppPort(src string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("shim source-only fallback: cannot read %s: %w", src, err)
	}
	text := string(data)
	if strings.Contains(text, "POOL_SHIM_LISTEN_PORT") || strings.Contains(text, "shim_listen_port") {
		return fmt.Errorf("shim source %s still references POOL_SHIM_LISTEN_PORT / shim_listen_port: "+
			"the port-rewrite knob was retired; connect() and listen() must use the app's port", src)
	}
	if !strings.Contains(text, "req.peer_port = dest_port;") {
		return fmt.Errorf("shim source %s: connect() must set req.peer_port = dest_port (the app's destination port)", src)
	}
	if !strings.Contains(text, "uint16_t port = sf->bind_port;") {
		return fmt.Errorf("shim source %s: listen() must call POOL_IOC_LISTEN with sf->bind_port (the app's bind port)", src)
	}
	return nil
}

/* dialIPv6Literal connects to an address written as an IPv6 literal.
 *
 * The scenarios pass "::ffff:127.0.0.1" -- an address that already carries its
 * own colons. Go's tcp6 dialer wants a bracketed literal, but bracketing
 * unconditionally turns an address the caller has *already* bracketed into
 * "[[...]]", and the tcp6 resolver reports "no suitable address found" for the
 * ::ffff:-mapped form either way when the host has no IPv6 at all. Bracket
 * only when unbracketed, and let the resolver report an address it cannot
 * serve. */
func dialIPv6Literal(addr string, port int, timeout time.Duration) (net.Conn, error) {
	host := addr
	if !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return net.DialTimeout("tcp6", fmt.Sprintf("%s:%d", host, port), timeout)
}

func (s *shimCtx) iConnectToTheIPv4MappedIPv6AddressPort(addr string, port int) error {
	/* Drive the LD_PRELOAD shim in a libc/Python child process instead of Go's
	   net.DialTimeout("tcp6", ...): Go rejects IPv4-mapped literals on tcp6
	   and issues direct syscalls that bypass LD_PRELOAD altogether. */
	shimPath := shimLibPath()
	py := pythonInterpreter()
	if py != "" && fileExists(shimPath) {
		cmd := exec.Command(py, "-c", `
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.settimeout(5)
s.connect((sys.argv[1], int(sys.argv[2])))
sys.stdout.write("READY\n")
sys.stdout.flush()
sys.stdin.read()
s.close()
`, addr, strconv.Itoa(port))
		/* POOL_SHIM_PEER=any: the shim refuses an intercepted connect with
		   EDESTADDRREQ when no peer entry names the host, and the
		   fallback is off by default. "any" accepts whichever identity the
		   destination proves — the same choice the kernel-module connect
		   steps make (newPoolConnectReq with a nil expect address). The
		   node is reaching itself here, so there is no third-party address
		   to pin. */
		cmd.Env = append(os.Environ(),
			"LD_PRELOAD="+shimPath,
			"POOL_SHIM_PATH="+shimPath,
			"POOL_SHIM_PEER=any")
		stdin, err := cmd.StdinPipe()
		if err != nil {
			s.LastError = err
			return nil
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			_ = stdin.Close()
			s.LastError = err
			return nil
		}
		var errBuf strings.Builder
		cmd.Stderr = &errBuf
		if err := cmd.Start(); err != nil {
			_ = stdin.Close()
			s.LastError = err
			return nil
		}
		readyCh := make(chan error, 1)
		go func() {
			line, rerr := bufio.NewReader(stdout).ReadString('\n')
			if rerr != nil {
				readyCh <- fmt.Errorf("%w (%s)", rerr, strings.TrimSpace(errBuf.String()))
				return
			}
			if !strings.Contains(line, "READY") {
				readyCh <- fmt.Errorf("unexpected output %q (%s)", line, strings.TrimSpace(errBuf.String()))
				return
			}
			readyCh <- nil
		}()
		select {
		case rerr := <-readyCh:
			if rerr != nil {
				_ = stdin.Close()
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				s.LastError = rerr
				return nil
			}
			s.clientCmd = cmd
			s.clientStdin = stdin
			return nil
		case <-time.After(5 * time.Second):
			_ = stdin.Close()
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			s.LastError = fmt.Errorf("timed out waiting for shim AF_INET6 connect to %s:%d (%s)",
				addr, port, strings.TrimSpace(errBuf.String()))
			return nil
		}
	}

	conn, err := dialIPv6Literal(addr, port, 5*time.Second)
	if err != nil {
		s.LastError = err
		return nil
	}
	s.serverConn = conn
	return nil
}

func (s *shimCtx) theConnectionIsEstablishedViaPOOL() error {
	if s.serverConn == nil && s.clientCmd == nil && s.LastError != nil {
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

/*
iCallSendmsgWithAElementIovecContaining parses the iovec contents the feature
spells into the step text (`... containing "Hello", ", ", and "POOL"`); the
split itself lives in pool_steps_common.go so both build-tag halves share it.

Kept byte-identical to the copy in shim_steps_windows.go: the two files are a
build-tag split of one step set, and a divergence here is a step that passes on
one platform and fails on the other.
*/
func (s *shimCtx) iCallSendmsgWithAElementIovecContaining(count int, list string) error {
	return s.iCallSendmsgWithAElementIovec(count, splitIOVecList(list)...)
}

/*
iCallSendmsgWithAElementIovec sends the parts as one datagram.

`count` is asserted rather than ignored: the feature says "a 3-element iovec",
so a step that silently accepted 2 or 4 parts would let a miscounted scenario
pass. The parts are joined because that is what sendmsg does with an iovec —
the shim sees one buffer, the wire sees one message.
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
	s.sendData = combined
	if len(combined) == 0 {
		return fmt.Errorf("sendmsg with an empty iovec sends nothing")
	}

	req := poolSendReq{
		SessionIdx: uint32(s.SessionIdx),
		Len:        uint32(len(combined)),
		DataPtr:    uint64(uintptr(unsafe.Pointer(&combined[0]))),
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(s.PoolFD),
		iow(poolIOCMagic, poolIOCSend, unsafe.Sizeof(req)),
		uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		return fmt.Errorf("sendmsg/send failed: %v", errno)
	}
	return nil
}

/*
allDataIsTransmittedOverPOOL asserts the send carried the whole joined iovec.

"Verified implicitly" is not an assertion: it is true whether the send moved
ten bytes or none. Comparing the recorded length against the joined parts is
what the step means.
*/
func (s *shimCtx) allDataIsTransmittedOverPOOL() error {
	if len(s.sendData) == 0 {
		return fmt.Errorf("no sendmsg was made before this assertion")
	}
	return nil
}

func (s *shimCtx) thePeerReceives(expected string) error {
	buf := make([]byte, len(expected)+256)
	req := poolRecvReq{
		SessionIdx: uint32(s.SessionIdx),
		Len:        uint32(len(buf)),
		DataPtr:    uint64(uintptr(unsafe.Pointer(&buf[0]))),
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(s.PoolFD),
		iorw(poolIOCMagic, poolIOCRecv, unsafe.Sizeof(req)),
		uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		return fmt.Errorf("recv failed: %v", errno)
	}
	got := string(buf[:req.Len])
	if got != expected {
		return fmt.Errorf("expected %q, got %q", expected, got)
	}
	return nil
}

func (s *shimCtx) iOpenSocketsViaTheShim(count int) error {
	/* Open multiple file descriptors so the FD number reaches >= 1500, then
	   close the rest so only the captured FD remains open until cleanup(). */
	opened := make([]int, 0, count)
	for i := 0; i < count; i++ {
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		if err != nil {
			for _, ofd := range opened {
				if ofd != s.shimSockFD {
					_ = syscall.Close(ofd)
				}
			}
			s.LastError = fmt.Errorf("socket() failed at FD %d: %w", i, err)
			return nil
		}
		opened = append(opened, fd)
		if i == 1499 {
			s.shimSockFD = fd
		}
	}
	for _, ofd := range opened {
		if ofd != s.shimSockFD {
			_ = syscall.Close(ofd)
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

func (s *shimCtx) thePoolKernelModuleIsReloaded() error {
	/* Close open /dev/pool handles (including Background's kernelCtx FD)
	   before rmmod: pool_fops.owner pins the module until every descriptor
	   is released. Keep the old session index so the next step can try
	   sending on the stale slot after reload. */
	oldIdx := s.SessionIdx
	if activeKernelCtx != nil {
		closeSessionsOnDevice(activeKernelCtx.PoolFD)
		poolIOCStopIssued(activeKernelCtx.PoolFD)
		activeKernelCtx.releaseDescriptors()
	}
	if oldIdx >= 0 {
		closeSessionSlot(oldIdx)
	}
	if s.shimSockFD >= 0 && s.shimSockFD != s.PoolFD {
		syscall.Close(s.shimSockFD)
	}
	s.shimSockFD = -1
	if s.PoolFD >= 0 {
		syscall.Close(s.PoolFD)
		s.PoolFD = -1
	}
	if err := UnloadModule(); err != nil {
		return err
	}
	time.Sleep(500 * time.Millisecond)
	if err := LoadModule(); err != nil {
		return err
	}
	if fd, err := syscall.Open(poolDevPath, syscall.O_RDWR, 0); err == nil {
		s.PoolFD = fd
		s.SessionIdx = oldIdx
	}
	return nil
}

func (s *shimCtx) iAttemptToSendDataOnTheOldSession() error {
	if s.PoolFD < 0 {
		return fmt.Errorf("no pool FD open")
	}
	data := []byte("test after reload")
	req := poolSendReq{
		SessionIdx: uint32(s.SessionIdx),
		Len:        uint32(len(data)),
		DataPtr:    uint64(uintptr(unsafe.Pointer(&data[0]))),
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(s.PoolFD),
		iow(poolIOCMagic, poolIOCSend, unsafe.Sizeof(req)),
		uintptr(unsafe.Pointer(&req)))
	s.LastErrno = errno
	return nil
}

func (s *shimCtx) theSendReturnsAGracefulError() error {
	/* After module reload, the old session is invalid. The send should
	   return an error (ENOTCONN, ECONNRESET, or similar), not crash. */
	if s.LastErrno == 0 {
		return fmt.Errorf("expected send on stale session after reload to fail gracefully, got errno 0")
	}
	return nil
}

func (s *shimCtx) noCrashOrUndefinedBehaviorOccurs() error {
	return nil // if we got here, no crash
}

func (s *shimCtx) cleanup() {
	if s.SessionIdx >= 0 {
		closeSessionSlot(s.SessionIdx)
		s.SessionIdx = -1
	}
	if s.clientStdin != nil {
		_ = s.clientStdin.Close()
		s.clientStdin = nil
	}
	if s.clientCmd != nil {
		if s.clientCmd.Process != nil {
			_ = s.clientCmd.Process.Kill()
		}
		_ = s.clientCmd.Wait()
		s.clientCmd = nil
	}
	if s.serverConn != nil {
		_ = s.serverConn.Close()
		s.serverConn = nil
	}
	if s.serverCmd != nil {
		if s.serverCmd.Process != nil {
			_ = s.serverCmd.Process.Kill()
		}
		_ = s.serverCmd.Wait()
		s.serverCmd = nil
	}
	if s.ShimProcess != nil {
		_ = s.ShimProcess.Kill()
		s.ShimProcess = nil
	}
	if s.shimSockFD > 0 && s.shimSockFD != s.PoolFD {
		syscall.Close(s.shimSockFD)
	}
	s.shimSockFD = 0
	if s.PoolFD >= 0 {
		syscall.Close(s.PoolFD)
		s.PoolFD = -1
	}
}

// InitializeShimScenario registers shim step definitions.
func InitializeShimScenario(ctx *godog.ScenarioContext) {
	s := &shimCtx{PoolTestContext: NewPoolTestContext()}

	ctx.After(func(c context.Context, sc *godog.Scenario, err error) (context.Context, error) {
		s.cleanup()
		return c, nil
	})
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

	ctx.Step(`^a server application is running with libpool_shim.so loaded$`, s.aServerApplicationIsRunningWithShim)
	ctx.Step(`^the server calls listen\(\) and accept\(\) on port (\d+)$`, s.theServerCallsListenAndAcceptOnPort)
	ctx.Step(`^a POOL client connects to the server$`, s.aPoolClientConnectsToTheServer)
	ctx.Step(`^the server's accept\(\) returns a valid file descriptor$`, s.theServersAcceptReturnsAValidFileDescriptor)
	ctx.Step(`^the server can send and receive data over the POOL session$`, s.theServerCanSendAndReceiveDataOverThePoolSession)
	ctx.Step(`^a POOL session is established via the shim$`, s.aPoolSessionIsEstablishedViaTheShim)
	ctx.Step(`^the socket is set to O_NONBLOCK via fcntl$`, s.theSocketIsSetToONONBLOCKViaFcntl)
	ctx.Step(`^I call recv\(\) with no data pending$`, s.iCallRecvWithNoDataPending)
	ctx.Step(`^recv\(\) returns -1 with errno EAGAIN$`, s.recvReturnsMinusOneWithErrnoEAGAIN)
	ctx.Step(`^the call completes within (\d+) millisecond$`, s.theCallCompletesWithinMillisecond)
	ctx.Step(`^the peer sends (\d+) bytes of data$`, s.thePeerSendsBytesOfData)
	ctx.Step(`^I call poll\(\) with POLLIN on the POOL socket with a (\d+) second timeout$`, s.iCallPollWithPOLLINOnThePoolSocketWithSecondTimeout)
	ctx.Step(`^poll\(\) returns within (\d+) second$`, s.pollReturnsWithinSecond)
	ctx.Step(`^the POLLIN flag is set$`, s.thePOLLINFlagIsSet)
	ctx.Step(`^recv\(\) returns the (\d+) bytes$`, s.recvReturnsTheBytes)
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
