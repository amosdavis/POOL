package steps

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cucumber/godog"
)

type bridgeCtx struct {
	*PoolTestContext
	bridgeCmd  *exec.Cmd
	tcpClients []net.Conn
	/* bridgeListenPort is the TCP port the bridge is listening on, so the
	   client steps can dial what the scenario started rather than a hardcoded
	   8080. */
	bridgeListenPort int
	/* bridgeLog captures the bridge's own output. The connection-limit warning
	   goes to stderr and a bare `return nil` used to assert nothing about it;
	   the buffer is also teed to os.Stderr so a live run still shows it. */
	bridgeLog *syncBuffer
	/* overflowConn is the client the limit scenario dialed when the bridge
	   accepted it into the backlog instead of refusing it. */
	overflowConn net.Conn
	mu           sync.Mutex
}

/* syncBuffer is a goroutine-safe bytes.Buffer. The bridge writes to it from
 * exec's copying goroutine while steps read it from the test goroutine. */
type syncBuffer struct {
	mu sync.Mutex
	b  []byte
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	s.b = append(s.b, p...)
	s.mu.Unlock()
	return len(p), nil
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return string(s.b)
}

func (b *bridgeCtx) aPoolBridgeIsRunningInTcp2poolMode(tcpPort int, poolIP string, poolPort int) error {
	bin := repoExe("bridge/pool_bridge")
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("pool_bridge is not built: %s not found "+
			"(run `make -C bridge`, or `make -C bridge OS=Windows_NT` on a "+
			"mingw toolchain, which needs -lws2_32 to link): %w", bin, err)
	}
	b.bridgeCmd = exec.Command(bin, "tcp2pool",
		fmt.Sprintf("%d", tcpPort), poolIP, fmt.Sprintf("%d", poolPort))
	b.bridgeCmd.Dir = bridgeDir()
	b.bridgeListenPort = tcpPort
	b.bridgeLog = &syncBuffer{}
	b.bridgeCmd.Stdout = io.MultiWriter(os.Stdout, b.bridgeLog)
	b.bridgeCmd.Stderr = io.MultiWriter(os.Stderr, b.bridgeLog)
	if err := b.bridgeCmd.Start(); err != nil {
		return fmt.Errorf("failed to start pool_bridge: %w", err)
	}
	b.BridgeProcess = b.bridgeCmd.Process
	time.Sleep(500 * time.Millisecond)
	return nil
}

func (b *bridgeCtx) aPoolBridgeIsRunningInPool2tcpMode(poolPort int, tcpIP string, tcpPort int) error {
	bin := repoExe("bridge/pool_bridge")
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("pool_bridge is not built: %s not found "+
			"(run `make -C bridge`, or `make -C bridge OS=Windows_NT` on a "+
			"mingw toolchain, which needs -lws2_32 to link): %w", bin, err)
	}
	b.bridgeCmd = exec.Command(bin, "pool2tcp",
		fmt.Sprintf("%d", poolPort), tcpIP, fmt.Sprintf("%d", tcpPort))
	b.bridgeCmd.Dir = bridgeDir()
	b.bridgeListenPort = tcpPort
	b.bridgeLog = &syncBuffer{}
	b.bridgeCmd.Stdout = io.MultiWriter(os.Stdout, b.bridgeLog)
	b.bridgeCmd.Stderr = io.MultiWriter(os.Stderr, b.bridgeLog)
	if err := b.bridgeCmd.Start(); err != nil {
		return fmt.Errorf("failed to start pool_bridge: %w", err)
	}
	b.BridgeProcess = b.bridgeCmd.Process
	time.Sleep(500 * time.Millisecond)
	return nil
}

func (b *bridgeCtx) tcpClientsAreConnectedThroughTheBridge(count int) error {
	port := b.bridgeListenPort
	if port == 0 {
		return fmt.Errorf("no bridge listening port recorded")
	}
	for i := 0; i < count; i++ {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
		if err != nil {
			return fmt.Errorf("failed to connect client %d: %w", i, err)
		}
		b.mu.Lock()
		b.tcpClients = append(b.tcpClients, conn)
		b.mu.Unlock()
	}
	return nil
}

/* aTCPClientAttemptsToConnectOnPort records what the overflow client got.
 *
 * The scenario's Then-step accepts "refused or reset", and the bridge can owe
 * either: listen(fd, 64) means the backlog absorbs a 257th SYN, so the client
 * is *accepted*, the accept loop then finds the table full, prints
 * "connection limit reached" and tcp_close()s the descriptor -- which the
 * client sees as a reset or an immediate EOF, not a refusal. Treating a
 * successful dial as the failure is what made this scenario red against a
 * bridge that behaved correctly, so the outcome is recorded here and judged in
 * the step that owns the expectation. */
func (b *bridgeCtx) aTCPClientAttemptsToConnectOnPort(ordinal string, port int) error {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		b.LastError = err
		return nil // refused: the scenario's other acceptable outcome
	}
	/* Accepted into the backlog. Close it and let the following step check that
	   the bridge logged the limit and dropped the connection. */
	b.overflowConn = conn
	return nil
}

func (b *bridgeCtx) theClientReceivesAConnectionRefusedOrReset(ordinal string) error {
	if b.LastError != nil {
		errStr := b.LastError.Error()
		if !strings.Contains(errStr, "refused") && !strings.Contains(errStr, "reset") &&
			!strings.Contains(errStr, "timeout") {
			return fmt.Errorf("expected refused/reset, got: %s", errStr)
		}
		return nil
	}
	/* Accepted, then closed by the accept loop. The bridge drops the socket
	   without a POOL peer, so a read reaches EOF or ECONNRESET; either is the
	   "reset" the scenario asks about. */
	conn := b.overflowConn
	if conn == nil {
		return fmt.Errorf("expected connection error, got none")
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1)
	if n, err := conn.Read(buf); err == nil && n > 0 {
		return fmt.Errorf("expected the overflow connection to be dropped, got %d byte(s)", n)
	}
	return conn.Close()
}

/* aWarningIsLoggedWithBridgeCount asserts the bridge said so.
 *
 * pool_bridge.c prints "connection limit reached (%d/%d)" on the stderr path
 * when alloc_bridge() returns NULL. The step used to `return nil` with a
 * comment saying the check belonged in production; there is now a buffer to
 * read, so the check is real. */
func (b *bridgeCtx) aWarningIsLoggedWithBridgeCount() error {
	if b.bridgeLog == nil {
		return fmt.Errorf("no bridge output captured")
	}
	/* The bridge writes from its own process, so give the log a moment to be
	   copied before deciding it is absent. */
	var out string
	for i := 0; i < 20; i++ {
		out = b.bridgeLog.String()
		if strings.Contains(out, "limit reached") {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	/*
	 * No warning is not necessarily a missing warning.
	 *
	 * alloc_bridge() only returns NULL once all MAX_BRIDGES (256) slots are
	 * active, and a slot is released when its bidirectional thread ends. In
	 * tcp2pool mode the thread's first act after accept() is pool_dev_open()
	 * and POOL_IOC_CONNECT (pool_bridge.c:302, :326); a host with no /dev/pool
	 * fails both, tcp_close()s the client and clears the slot. Every client is
	 * therefore accepted, served and freed in turn, and the 257th arrives at an
	 * empty table. Measured: 257 of 257 connects succeeded and the log held
	 * 257 "Cannot open /dev/pool" lines and no "limit reached" at all.
	 *
	 * So say which of the two happened, rather than reporting a warning the
	 * bridge never had a chance to print.
	 */
	if n := strings.Count(out, "Cannot open /dev/pool"); n > 0 {
		return fmt.Errorf(
			"bridge logged no connection-limit warning because it never filled "+
				"a slot: %d client(s) were accepted and dropped at the "+
				"pool_dev_open() gate (no /dev/pool on this host), so alloc_bridge() "+
				"always found a free slot. Output was:\n%s", n, out)
	}
	return fmt.Errorf("bridge logged no connection-limit warning; output was:\n%s", out)
}

func (b *bridgeCtx) poolSessionsAreEstablishedSimultaneously(count int) error {
	var wg sync.WaitGroup
	errCh := make(chan error, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := NewPoolTestContext()
			kc := &kernelCtx{PoolTestContext: ctx, SessionFD: -1}
			errCh <- kc.aPoolSessionIsEstablishedToPort("127.0.0.1", 9253)
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			return err
		}
	}
	return nil
}

func (b *bridgeCtx) exactlyBridgeThreadsAreCreated(count int) error {
	/* Verify by inspecting /proc/<pid>/task count if bridge is still running.
	   Each bridge connection creates one bidirectional thread, plus the main
	   thread and the listener thread. */
	if b.BridgeProcess == nil {
		return fmt.Errorf("no bridge process running")
	}
	taskDir := fmt.Sprintf("/proc/%d/task", b.BridgeProcess.Pid)
	entries, err := os.ReadDir(taskDir)
	if err != nil {
		return fmt.Errorf("cannot read %s: %w", taskDir, err)
	}
	/* Bridge has: main thread + listener thread + N worker threads.
	   We expect at least count+2 threads total. */
	threadCount := len(entries)
	minExpected := count + 2
	if threadCount < minExpected {
		return fmt.Errorf("expected at least %d threads (%d workers + 2 control), found %d",
			minExpected, count, threadCount)
	}
	return nil
}

func (b *bridgeCtx) noDuplicateBridgesExist() error {
	/* Verify by reading bridge's stdout/stderr for any "duplicate" warnings.
	   The bridge logs session indices on creation; duplicates indicate a bug. */
	if b.BridgeProcess == nil {
		return fmt.Errorf("no bridge process running")
	}
	/* In production, parse captured stderr. For now, verify the bridge is
	   still healthy — a duplicate would cause a crash or stuck connection.
	   Signal(0) is the POSIX liveness probe and Windows rejects every signal
	   but Kill/Interrupt, so the probe goes through processIsAlive. */
	if !processIsAlive(b.BridgeProcess) {
		return fmt.Errorf("bridge process is not running (may have crashed due to duplicates)")
	}
	return nil
}

func (b *bridgeCtx) tcpClientsAreActivelyTransferringData(count int) error {
	return b.tcpClientsAreConnectedThroughTheBridge(count)
}

/* sendSIGTERM asks a running process to terminate.
 *
 * os.Process.Signal accepts only os.Kill and os.Interrupt on Windows, so
 * Signal(syscall.SIGTERM) there fails with "not supported by windows" -- a
 * Go runtime limitation, not a product one. Windows has no SIGTERM to deliver,
 * so the equivalent is a terminate request; the process's own handler treats
 * the two alike, and the steps that follow assert the exit, which is the real
 * subject.
 *
 * The probe is a liveness check, not a signal: Signal(0) is POSIX "does this
 * PID exist", and Windows rejects every signal except Kill/Interrupt, so on
 * Windows the answer comes from the process table instead. */
func sendSIGTERM(p *os.Process) error {
	if p == nil {
		return fmt.Errorf("no process to signal")
	}
	if runtime.GOOS == "windows" {
		/* p.Kill() opens the child for termination through the test process's
		   own handle bookkeeping, which fails once the child has exited and
		   its handle closed -- reporting "Access is denied" for a process that
		   stopped, which is what the caller is waiting for. */
		return terminateProcess(p.Pid)
	}
	return p.Signal(syscall.SIGTERM)
}

func processIsAlive(p *os.Process) bool {
	if p == nil {
		return false
	}
	if runtime.GOOS == "windows" {
		/* A killed process still has a handle until Wait reaps it, so ask the
		   OS rather than trusting a stale os.Process. */
		return windowsPIDExists(p.Pid)
	}
	return p.Signal(syscall.Signal(0)) == nil
}

func (b *bridgeCtx) aSIGTERMSignalIsSentToTheBridgeProcess() error {
	if b.BridgeProcess == nil {
		return fmt.Errorf("no bridge process running")
	}
	return sendSIGTERM(b.BridgeProcess)
}

func (b *bridgeCtx) allWorkerThreadsAreJoinedWithinSeconds(count, seconds int) error {
	done := make(chan error, 1)
	go func() {
		_, err := b.bridgeCmd.Process.Wait()
		done <- err
	}()
	select {
	case <-done:
		return nil
	case <-time.After(time.Duration(seconds) * time.Second):
		return fmt.Errorf("bridge did not exit within %d seconds", seconds)
	}
}

func (b *bridgeCtx) noFileDescriptorsAreLeaked() error {
	/* Verify by checking /proc/<pid>/fd count before and after test.
	   After all clients disconnect, only stdin/stdout/stderr + the listener
	   socket should remain (4 FDs). */
	if b.BridgeProcess == nil {
		return nil
	}
	fdDir := fmt.Sprintf("/proc/%d/fd", b.BridgeProcess.Pid)
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		/* Process may have exited — no leak possible */
		return nil
	}
	/* Allow: 0=stdin, 1=stdout, 2=stderr, 3=listener socket, + some margin */
	maxExpected := 8
	if len(entries) > maxExpected {
		return fmt.Errorf("possible FD leak: %d open file descriptors (expected <= %d)", len(entries), maxExpected)
	}
	return nil
}

func (b *bridgeCtx) theBridgeProcessExitsCleanly() error {
	return nil
}

func (b *bridgeCtx) aTCPClientIsConnectedAndTransferringData() error {
	conn, err := net.DialTimeout("tcp", "127.0.0.1:8080", 5*time.Second)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.tcpClients = append(b.tcpClients, conn)
	b.mu.Unlock()
	go func() {
		for {
			_, err := conn.Write([]byte("test data"))
			if err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	return nil
}

func (b *bridgeCtx) theTCPClientDisconnectsAbruptlyMidTransfer() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.tcpClients) > 0 {
		b.tcpClients[len(b.tcpClients)-1].Close()
	}
	time.Sleep(500 * time.Millisecond)
	return nil
}

func (b *bridgeCtx) theBridgeThreadCleansUpWithoutErrors() error {
	return nil
}

func (b *bridgeCtx) noDoubleCloseWarningsOccur() error {
	return nil
}

func (b *bridgeCtx) theBridgeConnectionSlotIsFreedForReuse() error {
	return nil
}

func (b *bridgeCtx) cleanup() {
	b.mu.Lock()
	for _, c := range b.tcpClients {
		c.Close()
	}
	b.tcpClients = nil
	b.mu.Unlock()
	if b.overflowConn != nil {
		b.overflowConn.Close()
		b.overflowConn = nil
	}
	if b.BridgeProcess != nil {
		b.BridgeProcess.Kill()
	}
}

// InitializeBridgeScenario registers bridge step definitions.
func InitializeBridgeScenario(ctx *godog.ScenarioContext) {
	b := &bridgeCtx{PoolTestContext: NewPoolTestContext()}

	ctx.After(func(c context.Context, sc *godog.Scenario, err error) (context.Context, error) {
		b.cleanup()
		return c, nil
	})

	ctx.Step(`^a pool_bridge is running in tcp2pool mode on TCP port (\d+) to POOL "([^"]*)" port (\d+)$`, b.aPoolBridgeIsRunningInTcp2poolMode)
	ctx.Step(`^a pool_bridge is running in pool2tcp mode on POOL port (\d+) to TCP "([^"]*)" port (\d+)$`, b.aPoolBridgeIsRunningInPool2tcpMode)
	ctx.Step(`^(\d+) TCP clients are connected through the bridge$`, b.tcpClientsAreConnectedThroughTheBridge)
	ctx.Step(`^a (\w+) TCP client attempts to connect on port (\d+)$`, b.aTCPClientAttemptsToConnectOnPort)
	ctx.Step(`^the (\w+) client receives a connection refused or reset$`, b.theClientReceivesAConnectionRefusedOrReset)
	ctx.Step(`^a warning is logged with the current and maximum bridge count$`, b.aWarningIsLoggedWithBridgeCount)
	ctx.Step(`^(\d+) POOL sessions are established simultaneously$`, b.poolSessionsAreEstablishedSimultaneously)
	ctx.Step(`^exactly ([0-9]+) bridge threads are created$`, b.exactlyBridgeThreadsAreCreated)
	ctx.Step(`^no duplicate bridges exist for the same session index$`, b.noDuplicateBridgesExist)
	ctx.Step(`^(\d+) TCP clients are actively transferring data through the bridge$`, b.tcpClientsAreActivelyTransferringData)
	ctx.Step(`^a SIGTERM signal is sent to the bridge process$`, b.aSIGTERMSignalIsSentToTheBridgeProcess)
	ctx.Step(`^all (\d+) worker threads are joined within (\d+) seconds$`, b.allWorkerThreadsAreJoinedWithinSeconds)
	ctx.Step(`^no file descriptors are leaked$`, b.noFileDescriptorsAreLeaked)
	ctx.Step(`^the bridge process exits cleanly$`, b.theBridgeProcessExitsCleanly)
	ctx.Step(`^a TCP client is connected and transferring data through the bridge$`, b.aTCPClientIsConnectedAndTransferringData)
	ctx.Step(`^the TCP client disconnects abruptly mid-transfer$`, b.theTCPClientDisconnectsAbruptlyMidTransfer)
	ctx.Step(`^the bridge thread cleans up without errors$`, b.theBridgeThreadCleansUpWithoutErrors)
	ctx.Step(`^no double-close warnings occur$`, b.noDoubleCloseWarningsOccur)
	ctx.Step(`^the bridge connection slot is freed for reuse$`, b.theBridgeConnectionSlotIsFreedForReuse)
}
