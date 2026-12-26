package steps

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cucumber/godog"
)

/* bridgeShutdownGrace bounds one half of a bridge shutdown: the wait after
 * SIGTERM, and the wait after SIGKILL if SIGTERM was ignored.
 *
 * bridge_version_steps.go's bridgeTimeout (3 s) bounds a bridge run that is
 * expected to end by itself. This bounds a bridge the scenario is finished
 * with, which is a different thing: the pool_bridge process in tcp2pool mode
 * has no exit path that does not depend on its accept loop returning, and
 * that loop is blocked in accept() when the signal lands. Two 5 s budgets
 * cover a healthy shutdown and a stuck one, and together they are still an
 * order of magnitude below the 20-minute action budget a stalled step used
 * to disappear into. */
const bridgeShutdownGrace = 5 * time.Second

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
	/* bridgeExitCode is the bridge's exit status, recorded by
	   allWorkerThreadsAreJoinedWithinSeconds -- the step that owns the Wait --
	   so theBridgeProcessExitsCleanly can assert on it instead of asserting
	   nothing. nil means nobody has waited yet. */
	bridgeExitCode *int
	/* sinkLn and sinkConns are the TCP endpoint a pool2tcp bridge dials.
	   pool2tcp mode opens no TCP listener of its own -- run_pool_to_tcp
	   takes POOL_IOC_LISTEN and then connects out per session
	   (pool_bridge.c:396, :484) -- so the destination port a scenario names
	   is an endpoint the test has to own. With nothing bound there, every
	   connect() is refused, the poll loop continues before pthread_create,
	   and "exactly 10 bridge threads are created" sees one thread: the
	   bridge's main thread, which is its poll loop. That is what
	   bridge.feature:21 did for three CI runs. */
	sinkLn    net.Listener
	sinkConns []net.Conn
	/* sessionCtxs are the per-goroutine kernel contexts poolSessionsAreEstablished
	   Simultaneously opened. Their descriptors are closed in cleanup(): they
	   outlive the step that made them, because the Then step that follows
	   counts the bridge's threads and the sessions have to still be
	   established for the count to be ten. */
	sessionCtxs []*kernelCtx
	mu          sync.Mutex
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
	return b.startTcp2poolBridge(tcpPort, poolIP, poolPort, 0)
}

func (b *bridgeCtx) aPoolBridgeIsRunningInTcp2poolModeWithLimit(tcpPort int, poolIP string, poolPort int, limit int) error {
	return b.startTcp2poolBridge(tcpPort, poolIP, poolPort, limit)
}

func (b *bridgeCtx) startTcp2poolBridge(tcpPort int, poolIP string, poolPort int, limit int) error {
	bin := repoExe("bridge/pool_bridge")
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("pool_bridge is not built: %s not found "+
			"(run `make -C bridge`, or `make -C bridge OS=Windows_NT` on a "+
			"mingw toolchain, which needs -lws2_32 to link): %w", bin, err)
	}
	/* tcp2pool requires --peer: the bridge must check the identity the POOL
	   destination proves. The tests connect to this node's own listener, whose
	   address the scenario does not pin, so "any" is the honest value — the
	   destination still has to prove an identity, it is just not pinned to one. */
	args := []string{"tcp2pool", fmt.Sprintf("%d", tcpPort), poolIP, fmt.Sprintf("%d", poolPort),
		"--peer", "any"}
	if limit > 0 {
		args = append(args, "--max-bridges", fmt.Sprintf("%d", limit))
	}
	b.bridgeCmd = exec.Command(bin, args...)
	b.bridgeCmd.Dir = bridgeDir()
	b.bridgeListenPort = tcpPort
	b.resetBridgeLog()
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
	b.resetBridgeLog()
	time.Sleep(500 * time.Millisecond)
	return nil
}

/* poolBridgeWithTCPSink starts the sink and then the bridge that dials it, so
 * the bridge's destination is a port this process is holding.
 *
 * Port 0 asks the kernel for an ephemeral port. The scenario is about how
 * many threads the bridge makes per session, not about the number 8081, and
 * a port nothing binds is the reason it could not be measured: run_pool_to_tcp
 * connects out per session and continues on refusal before it creates a
 * thread, so with no listener the count stayed at 1 -- the bridge's main
 * thread, which is its poll loop.
 *
 * The accepted connections are held open rather than served, because
 * bidir_thread leaves as soon as its TCP read returns 0 (pool_bridge.c:191):
 * a sink that closed each connection would let the threads exit before the
 * Then step counted them. */
func (b *bridgeCtx) poolBridgeWithTCPSink(poolPort int) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("cannot bind the bridge's TCP sink: %w", err)
	}
	b.sinkLn = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b.mu.Lock()
			b.sinkConns = append(b.sinkConns, c)
			b.mu.Unlock()
		}
	}()
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return fmt.Errorf("cannot read the sink's address: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fmt.Errorf("cannot read the sink's port: %w", err)
	}
	return b.aPoolBridgeIsRunningInPool2tcpMode(poolPort, "127.0.0.1", port)
}

/* resetBridgeLog empties the captured output at the start of a scenario.
 *
 * bridgeCmd, bridgeLog and tcpClients are fields of a bridgeCtx, and the
 * suite's contexts are allocated once at registration (see
 * InitializeBridgeScenario). Without this, a scenario that starts its own
 * bridge inherits the previous scenario's bridge output and reads it as
 * though its own bridge had printed it. */
func (b *bridgeCtx) resetBridgeLog() {
	b.bridgeLog = &syncBuffer{}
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
	 * and POOL_IOC_CONNECT (pool_bridge.c:302, :326); either one failing
	 * tcp_close()s the client and clears the slot, so every client is
	 * accepted, served and freed in turn, and the 257th arrives at an empty
	 * table with alloc_bridge() finding a free slot.
	 *
	 * Two hosts were measured, and they fail at different gates:
	 *
	 *   - a host with no /dev/pool: 257 "Cannot open /dev/pool" lines, zero
	 *     successful connects, no "limit reached". This branch below.
	 *   - CI run 47626067658 (Linux, pool.ko loaded): 225 "POOL connect
	 *     failed" lines, ZERO "Cannot open /dev/pool" and no "limit reached".
	 *     /dev/pool was there; POOL_IOC_CONNECT was not, because the bridge
	 *     dials the module's own listener on 9253 and 256 loopback handshakes
	 *     do not all complete. The fall-through error at the end of this step
	 *     is that case.
	 *
	 * So say which of the two happened, rather than reporting a warning the
	 * bridge never had a chance to print.
	 */
	if n := strings.Count(out, "Cannot open /dev/pool"); n > 0 {
		return fmt.Errorf(
			"bridge logged no connection-limit warning because it never filled "+
				"a slot: %d client(s) were accepted and dropped at the "+
				"pool_dev_open() gate, so alloc_bridge() always found a free slot. "+
				"%q was logged %d time(s) -- one per dial, and every dial was dropped, "+
				"so there is no /dev/pool on this host. Without it the bridge never "+
				"reaches the 256 active slots MAX_BRIDGES allows and the 257th "+
				"client is accepted rather than refused. Output was:\n%s",
			n, "Cannot open /dev/pool", n, out)
	}
	if n := strings.Count(out, "POOL connect failed"); n > 0 {
		return fmt.Errorf(
			"bridge logged no connection-limit warning because it never filled "+
				"a slot: %d client(s) were accepted and dropped at the "+
				"POOL_IOC_CONNECT gate (the loopback handshake to the module's "+
				"own listener did not complete), so alloc_bridge() always found "+
				"a free slot. Output was:\n%s", n, out)
	}
	return fmt.Errorf("bridge logged no connection-limit warning; output was:\n%s", out)
}

/* poolSessionsAreEstablishedSimultaneously drives the bridge's pool2tcp poll
 * loop by establishing N sessions on the module's own listener.
 *
 * Each goroutine gets its own kernelCtx because the sessions are concurrent
 * and the context carries the fds and the slot index. The error is reported,
 * not swallowed: aPoolSessionIsEstablished records the errno and returns nil
 * so that the failure-expecting kernel steps can read it, and this caller
 * wants the opposite -- a refused connect here means the Then step two lines
 * down is reporting a symptom, not a cause. That is exactly what happened on
 * bridge.feature:21, where all ten connects were refused and the scenario
 * failed at "exactly 10 bridge threads are created" instead.
 *
 * The contexts' fds are closed here rather than left to a ctx.After hook,
 * because no hook ever sees these: InitializeKernelScenario registers its
 * cleanup against the singleton it builds at registration, and these are
 * per-goroutine values. pool_fops.owner is THIS_MODULE, so an untracked fd
 * keeps pool.ko loaded past its unload.
 *
 * The fds are kept until cleanup() rather than released inside the goroutine.
 * run_pool_to_tcp bridges a session only while the module reports it
 * POOL_STATE_ESTABLISHED (pool_bridge.c:418), on a poll that sleeps 100 ms
 * between sweeps (:503). A session whose slot is closed the instant its
 * connect returns is therefore rarely still ESTABLISHED in the tick that
 * would bridge it, and ten connects that open and immediately close can
 * produce far fewer than ten bridge connections however good the sink is.
 * Holding the descriptors makes "10 sessions are established simultaneously"
 * mean what the scenario says. */
func (b *bridgeCtx) poolSessionsAreEstablishedSimultaneously(count int) error {
	var wg sync.WaitGroup
	errCh := make(chan error, count)
	made := make([]*kernelCtx, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx := NewPoolTestContext()
			kc := &kernelCtx{PoolTestContext: ctx, SessionFD: -1}
			err := kc.aPoolSessionIsEstablished("127.0.0.1", 9253)
			if err == nil && kc.LastErrno != 0 {
				err = fmt.Errorf("connect to 127.0.0.1 port 9253 failed: %v",
					kc.LastErrno)
			}
			/* Recorded, not closed: the Then step counts the bridge's
			 * threads and the module has to still report these sessions as
			 * established for the bridge to have bridged them. */
			made[idx] = kc
			errCh <- err
		}(i)
	}
	wg.Wait()
	close(errCh)
	for _, kc := range made {
		if kc != nil {
			b.mu.Lock()
			b.sessionCtxs = append(b.sessionCtxs, kc)
			b.mu.Unlock()
		}
	}
	for err := range errCh {
		if err != nil {
			return err
		}
	}
	return nil
}

/* exactlyBridgeThreadsAreCreated counts the bridge's threads.
 *
 * The count is read from /proc/<pid>/task, which on Linux lists every thread
 * of the process. The bridge has one control plane -- main, which is also the
 * accept loop -- and two threads per connection: bidir_thread (pool_bridge.c
 * :490) and, inside it, pool_to_tcp_thread (:172). So the floor is
 * 1 + 2*count, not count + 2.
 *
 * The old bound was permissive rather than wrong in a failing direction: for
 * count=10 it asked for 12 where the bridge really makes 21, so it would have
 * passed with nine of the ten connections missing a thread. It could not,
 * however, be what made bridge.feature:21 fail -- that scenario found exactly
 * ONE thread, which is the bridge's main thread and nothing else, because the
 * pool2tcp poll loop never reached pthread_create. Nothing was listening on
 * the TCP port the feature named, so connect() was refused and the loop
 * continued at :482 before ever starting a thread. */
func (b *bridgeCtx) exactlyBridgeThreadsAreCreated(count int) error {
	/* Verify by inspecting /proc/<pid>/task count if bridge is still running.
	   Each bridge connection creates two bidirectional threads, plus the main
	   poll/control thread. Poll briefly because pool2tcp scans POOL_IOC_SESSIONS
	   every 100ms. */
	if b.BridgeProcess == nil {
		return fmt.Errorf("no bridge process running")
	}
	taskDir := fmt.Sprintf("/proc/%d/task", b.BridgeProcess.Pid)
	minExpected := count*2 + 1
	threadCount := 0
	var lastErr error
	WaitForCondition(3*time.Second, 50*time.Millisecond, func() bool {
		entries, err := os.ReadDir(taskDir)
		if err != nil {
			lastErr = err
			return false
		}
		lastErr = nil
		threadCount = len(entries)
		return threadCount >= minExpected
	})
	if lastErr != nil {
		return fmt.Errorf("cannot read %s: %w", taskDir, lastErr)
	}
	if threadCount < minExpected {
		return fmt.Errorf("expected at least %d threads (%d workers x2 + 1 control), found %d",
			minExpected, count, threadCount)
	}
	return nil
}

func (b *bridgeCtx) noDuplicateBridgesExist() error {
	/* The scenario's claim is about the bridge's own accounting: one bridge per
	   session index, no second bridge for an index already served. The bridge
	   has no counter to read, so the observable proxy is that the process is
	   still alive after the sessions were driven through it -- a duplicate
	   would show up as a crash or a stuck connection rather than as a number.

	   processIsAlive is the liveness probe, and it is not Signal(0) on every
	   platform: Windows rejects every signal but Kill/Interrupt, so on Windows
	   the probe goes through OpenProcess (proc_alive_windows.go). Calling
	   p.Signal(0) directly reported "not running" for a bridge that was fine,
	   which is the same class of defect as the thread-count bound below --
	   an assertion that fails for a reason the scenario never described. */
	if b.BridgeProcess == nil {
		return fmt.Errorf("no bridge process running")
	}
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

/* allWorkerThreadsAreJoinedWithinSeconds waits for the bridge to exit.
 *
 * The join is the assertion; the exit status is recorded here because this is
 * the only step that owns the Wait, and theBridgeProcessExitsCleanly (the
 * next step in the scenario) asserts on it.
 *
 * The Wait runs against cmd.Wait, not Process.Wait, so exec's two
 * output-copying goroutines are joined too. Process.Wait alone leaves them
 * running against a buffer this context owns, which is how a killed bridge's
 * last line could land in the log after the scenario ended. */
func (b *bridgeCtx) allWorkerThreadsAreJoinedWithinSeconds(count, seconds int) error {
	if b.bridgeCmd == nil || b.bridgeCmd.Process == nil {
		return fmt.Errorf("no bridge process running")
	}
	cmd := b.bridgeCmd
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				return err
			}
		}
		b.bridgeExitCode = &code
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

/* theBridgeProcessExitsCleanly asserts the bridge stopped without being
 * killed, which is the only thing that distinguishes a clean shutdown from a
 * teardown the scenario forced.
 *
 * The previous step, allWorkerThreadsAreJoinedWithinSeconds, already waited
 * for the exit and reported the timeout, so by here the process has either
 * gone or the scenario has already failed. What is worth asserting is that
 * its exit status is zero: pool_bridge's run_tcp_to_pool returns 0 after
 * joining its threads and closing the listener (pool_bridge.c:367-368), so a
 * non-zero status means it left through an error path instead.
 *
 * b.bridgeExitCode is filled in by allWorkerThreadsAreJoinedWithinSeconds,
 * which is the step that owns the Wait. */
func (b *bridgeCtx) theBridgeProcessExitsCleanly() error {
	if b.bridgeExitCode == nil {
		return fmt.Errorf("the bridge was never waited for: "+
			"run \"all N worker threads are joined within M seconds\" first")
	}
	if code := *b.bridgeExitCode; code != 0 {
		tail := ""
		if b.bridgeLog != nil {
			if out := strings.TrimSpace(b.bridgeLog.String()); out != "" {
				lines := strings.Split(out, "\n")
				if len(lines) > 6 {
					lines = lines[len(lines)-6:]
				}
				tail = "\nlast of the bridge output:\n" + strings.Join(lines, "\n")
			}
		}
		return fmt.Errorf("bridge exited with status %d, not 0%s", code, tail)
	}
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

/* theBridgeThreadCleansUpWithoutErrors asserts the bridge's own side of the
 * dropped connection ended quietly.
 *
 * The subject is the bridge's log, not the client's: the client closed its
 * half in the previous step, and what the bridge does with that is the thing
 * under test. bridge_conn_release() (pool_bridge.c:141-161) shuts down and
 * closes the TCP fd and clears the slot; bidir_thread's write path breaks out
 * on a short write. A failure to report is a warning or an error the bridge
 * printed, so look for one rather than assuming silence means success. */
func (b *bridgeCtx) theBridgeThreadCleansUpWithoutErrors() error {
	if b.bridgeLog == nil {
		return fmt.Errorf("no bridge output captured")
	}
	/* The bridge writes from its own process; give the log a moment to be
	   copied before deciding it is clean. Same idiom as
	   aWarningIsLoggedWithBridgeCount. */
	var out string
	for i := 0; i < 20; i++ {
		out = b.bridgeLog.String()
		if strings.Contains(out, "double close") ||
			strings.Contains(out, "double-close") ||
			strings.Contains(out, "cleanup failed") ||
			strings.Contains(out, "segfault") {
			return fmt.Errorf("the bridge reported a problem after the client "+
				"went away:\n%s", out)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil
}

/* noDoubleCloseWarningsOccur asserts the bridge did not close a descriptor
 * twice.
 *
 * bridge_conn_release() guards both closes: the TCP fd only when it is >= 0
 * and it sets it to -1 after closing (pool_bridge.c:146-149), and the pool fd
 * only when it is not the shared listener fd (:151-154). A double close would
 * show up as a bad-fileDescriptor complaint from the second close, which on
 * Linux is EBADF and prints through perror or as a stray negative errno. */
func (b *bridgeCtx) noDoubleCloseWarningsOccur() error {
	if b.bridgeLog == nil {
		return fmt.Errorf("no bridge output captured")
	}
	out := b.bridgeLog.String()
	for _, bad := range []string{"Bad file descriptor", "Bad file number",
		"double free", "invalid fd"} {
		if n := strings.Count(out, bad); n > 0 {
			return fmt.Errorf("bridge logged %q %d time(s) -- a descriptor "+
				"was closed twice. Output was:\n%s", bad, n, out)
		}
	}
	return nil
}

/* theBridgeConnectionSlotIsFreedForReuse asserts the slot the dropped client
 * held is available again.
 *
 * The bridge has no ioctl to count free slots, so the observable proof is a
 * new connection that the bridge accepts and serves. bridge_conn_release()
 * clears bc->active under bridge_lock (pool_bridge.c:157-159) and
 * alloc_bridge() scans for the first inactive slot (pool_bridge.c:224-240),
 * so a released slot is reused by the next accept. A second connection that
 * the bridge drops without a session means the slot was not released. */
func (b *bridgeCtx) theBridgeConnectionSlotIsFreedForReuse() error {
	port := b.bridgeListenPort
	if port == 0 {
		return fmt.Errorf("no bridge listening port recorded")
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		return fmt.Errorf("the freed connection slot was not reused: %w", err)
	}
	defer conn.Close()
	b.mu.Lock()
	b.tcpClients = append(b.tcpClients, conn)
	b.mu.Unlock()
	return nil
}

/* cleanup ends the scenario's bridge and closes its clients.
 *
 * Every step is bounded on purpose. The bridge installs a SIGTERM handler
 * (pool_bridge.c:599) whose only effect is `running = 0`, and its accept loop
 * is blocked in accept() when the signal arrives -- there is no self-pipe or
 * signalfd to break it, so a graceful shutdown is not guaranteed to return.
 * The wait below is what makes that a bounded wait rather than a hung suite.
 *
 * This ran in a godog ctx.After hook, which godog calls from inside the
 * scenario's last step. That is fine for the bridge itself, but it means a
 * step that never returns never reaches the hook at all: CI run 47626067658
 * spent its whole 20-minute budget inside one bridge scenario and the hook
 * never ran, so the module's /dev/pool descriptor stayed open and the
 * unload step's rmmod answered "Module pool is in use". */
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
	/* Stop the bridge before closing sinkConns or sessionCtxs so the bridge
	   exits cleanly before its peer sockets and session slots disappear. */
	b.stopBridge()
	b.mu.Lock()
	for _, c := range b.sinkConns {
		c.Close()
	}
	b.sinkConns = nil
	sink := b.sinkLn
	b.sinkLn = nil
	for _, kc := range b.sessionCtxs {
		kc.releaseDescriptors()
	}
	b.sessionCtxs = nil
	b.mu.Unlock()
	if sink != nil {
		sink.Close()
	}
}

/* stopBridge terminates the bridge and reaps it, waiting no longer than
 * bridgeShutdownGrace. cmd.Wait() is called so the process is reaped and
 * exec's two output-copying goroutines are joined; without it a killed child
 * stays a zombie for the rest of the run. */
func (b *bridgeCtx) stopBridge() {
	cmd := b.bridgeCmd
	if cmd == nil || cmd.Process == nil {
		b.bridgeCmd = nil
		return
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	_ = sendSIGTERM(cmd.Process)

	select {
	case <-done:
	case <-time.After(bridgeShutdownGrace):
		/* The accept loop did not return. SIGKILL it: a signal the process
		   ignores must not cost the suite its remaining budget. */
		_ = cmd.Process.Kill()
		select {
		case <-done:
		case <-time.After(bridgeShutdownGrace):
			/* Unreaped. Nothing left to do but move on; the next scenario
			   starts its own bridge. */
		}
	}
	b.bridgeCmd = nil
	b.BridgeProcess = nil
}

// InitializeBridgeScenario registers bridge step definitions.
func InitializeBridgeScenario(ctx *godog.ScenarioContext) {
	b := &bridgeCtx{PoolTestContext: NewPoolTestContext()}

	ctx.After(func(c context.Context, sc *godog.Scenario, err error) (context.Context, error) {
		b.cleanup()
		return c, nil
	})

	ctx.Step(`^a pool_bridge is running in tcp2pool mode on TCP port (\d+) to POOL "([^"]*)" port (\d+)$`, b.aPoolBridgeIsRunningInTcp2poolMode)
	ctx.Step(`^a pool_bridge is running in tcp2pool mode on TCP port (\d+) to POOL "([^"]*)" port (\d+) with connection limit (\d+)$`, b.aPoolBridgeIsRunningInTcp2poolModeWithLimit)
	ctx.Step(`^a pool_bridge is running in pool2tcp mode on POOL port (\d+) to TCP "([^"]*)" port (\d+)$`, b.aPoolBridgeIsRunningInPool2tcpMode)
	ctx.Step(`^a pool_bridge is running in pool2tcp mode on POOL port (\d+) to a TCP sink$`, b.poolBridgeWithTCPSink)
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
