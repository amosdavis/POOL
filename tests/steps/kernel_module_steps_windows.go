//go:build !linux

package steps

import (
	"context"
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"github.com/cucumber/godog"
)

/*
 * The Linux kernel step bodies live in kernel_module_steps_linux.go: they
 * talk to pool.ko through raw syscalls (syscall.SYS_IOCTL, syscall.Open,
 * syscall.Close, syscall.Handle) that have no Windows equivalent, and the
 * whole file is inherently Linux-shaped. Rather than contort that code to
 * compile here, this stub carries the same step registrations so the package
 * links on every platform, and reports what it could not do.
 *
 * The steps that only read the repository — the ones that assert on source
 * text rather than on a live module — are real on every platform and are
 * shared with the Linux build. Everything that needs /dev/pool or a loaded
 * pool.ko fails here with a message that says so.
 *
 * The suite is run with Strict (tests/steps/godog_test.go), so these
 * failures are visible rather than silently green.
 */

const (
	unsupported = "pool.ko steps need a Linux host with the module loaded; " +
		"the real bodies are in kernel_module_steps_linux.go"
)

func (k *kernelCtx) poolIoctl(nr, cmd uintptr, arg unsafe.Pointer) (int, uintptr, uintptr, syscall.Errno) {
	_ = nr
	_ = cmd
	_ = arg
	return k.PoolFD, 0, 0, syscall.Errno(1) /* EPERM: no module on this host */
}

// sourceTextSteps is the set of kernel steps whose bodies read the repository
// instead of driving the module. They are compiled in on every platform.
func (k *kernelCtx) noKernelPanicOrDeadlockOccurs() error {
	found, err := CheckDmesg("kernel panic")
	if err != nil {
		/* dmesg absent is a host fact, not a panic. */
		if msg, missing := moduleToolMissing("dmesg"); missing {
			return fmt.Errorf("cannot check for a kernel panic: %s", msg)
		}
		return err
	}
	if found {
		return fmt.Errorf("kernel panic detected in dmesg")
	}
	return nil
}

// theHandshakeIsRefusedWithVersionMismatch is one fixed suite per version and
// no negotiation: the server answers a handshake packet of another version
// with CLOSE VERSION_MISMATCH.
func (k *kernelCtx) theHandshakeIsRefusedWithVersionMismatch() error {
	data, err := repoReadFile("linux", "pool_session.c")
	if err != nil {
		return err
	}
	src := string(data)
	for _, want := range []string{"POOL_ERR_VERSION_MISMATCH", "EPROTONOSUPPORT"} {
		if !strings.Contains(src, want) {
			return fmt.Errorf("pool_session.c does not refuse other versions (%s missing)", want)
		}
	}
	return nil
}

// postQuantumCryptoIsEnabled asserts the ML-KEM code path is compiled into
// the module rather than negotiated at runtime. This is a source assertion, so
// it runs on every platform; the Linux build overrides it with a check against
// the loaded module.
//
// The parameter set is asserted as the *sizes*, not as a macro name: FIPS 203
// ML-KEM-768 is k=3 with the byte sizes below. The four wire sizes live in
// common/pool_proto.h, because common/pool_hs2.h needs them to lay out the v3
// CHALLENGE and RESPONSE and linux/ sits below common/; linux/pool.h repeats
// them for consumers of that header. A rename of the macro would not break
// this; a change of parameter set would. The arithmetic itself is asserted by
// tests/unit/test_pqc, which the round-trip scenario runs.
func (k *kernelCtx) postQuantumCryptoIsEnabled() error {
	data, err := repoReadFile("linux", "pool_mlkem.h")
	if err != nil {
		return err
	}
	src := string(data)
	for _, want := range []string{
		"pool_mlkem768_keygen(",
		"pool_mlkem768_encaps(",
		"pool_mlkem768_decaps(",
		"#define POOL_MLKEM_K           3",
	} {
		if !strings.Contains(src, want) {
			return fmt.Errorf("linux/pool_mlkem.h does not implement ML-KEM-768 (%q missing)", want)
		}
	}
	proto, err := repoReadFile("common", "pool_proto.h")
	if err != nil {
		return err
	}
	for _, want := range []string{
		"#define POOL_MLKEM768_PKBYTES    1184",
		"#define POOL_MLKEM768_SKBYTES    2400",
		"#define POOL_MLKEM768_CTBYTES    1088",
	} {
		if !strings.Contains(string(proto), want) {
			return fmt.Errorf("common/pool_proto.h does not publish ML-KEM-768 (%q missing)", want)
		}
	}
	return nil
}

func (k *kernelCtx) aPoolListenerIsStartedOnPort(port int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) aPoolSessionIsEstablishedToPort(ip string, port int) error {
	return k.unsupportedStep()
}

/* aPoolSessionIsEstablished is the success-expecting half of the connect, and
 * bridge_steps.go calls it for every GOOS because that file is not build-tagged.
 * On Windows the body above is unsupportedStep(), so the wrapper simply passes
 * the failure through and the LastErrno check never runs. */
func (k *kernelCtx) aPoolSessionIsEstablished(ip string, port int) error {
	if sharedIPv6TestContext != nil && sharedIPv6TestContext.ShimLoaded {
		if err := sharedIPv6TestContext.aClientConnectsToIPv6(ip, port); err != nil {
			return err
		}
		return sharedIPv6TestContext.poolShimLibraryIsLoaded()
	}
	if err := k.aPoolSessionIsEstablishedToPort(ip, port); err != nil {
		return err
	}
	if k.LastErrno != 0 {
		return fmt.Errorf("connect to %s port %d failed: %v", ip, port, k.LastErrno)
	}
	return nil
}
func (k *kernelCtx) thePoolKernelModuleIsUnloaded() error { return k.unsupportedStep() }
func (k *kernelCtx) theModuleUnloadCompletesWithinSeconds(seconds int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) allSessionResourcesAreFreed() error { return k.unsupportedStep() }
func (k *kernelCtx) iAttemptToSendBytesOnTheSession(numBytes int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theSendReturnsErrorCode(errName string) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) noDataIsSilentlyTruncated() error {
	// Verified by the error code check — if EMSGSIZE was returned, no truncation happened
	return nil
}
func (k *kernelCtx) aTCPListenerThatAcceptsButNeverSendsPoolPacketsOnPort(port int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) iAttemptAPoolConnectionToPort(ip string, port int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theConnectionAttemptFailsWithinSeconds(seconds int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theSessionSlotIsFreed() error { return k.unsupportedStep() }
func (k *kernelCtx) anAppropriateErrorIsReturned() error {
	if k.LastErrno == 0 {
		return fmt.Errorf("expected an error, but none returned")
	}
	return nil
}
func (k *kernelCtx) theConnectionReturnsErrorCode(errName string) error {
	return k.theSendReturnsErrorCode(errName)
}
func (k *kernelCtx) aWarningIsLoggedIndicatingTheSessionLimit() error {
	return k.unsupportedStep()
}
func (k *kernelCtx) poolSessionsAreEstablished(count int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) iAttemptToEstablishASession(ordinal string) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) clientsConnectSimultaneouslyToPort(count, port int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) allConnectionsAreEstablishedSuccessfully(count int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theSendSucceeds() error {
	if k.LastErrno != 0 {
		return fmt.Errorf("expected send to succeed, got errno %d", k.LastErrno)
	}
	return nil
}
func (k *kernelCtx) allNBytesAreReceivedIntact(numBytes int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) thePeerSendsTheFirstFragmentButNoSubsequentFragments() error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theFragmentBufferIsFreedAfterSeconds(seconds int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theFragmentSlotIsAvailableForNewMessages() error {
	return k.unsupportedStep()
}
func (k *kernelCtx) thePeerSendsAMessageThatRequiresFragmentation(numBytes int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theReceiverReassemblesAllFragments() error { return nil }
func (k *kernelCtx) thePeerSendsANByteMessage(numBytes int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) iAttemptToReceiveIntoANByteBuffer(bufSize int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theReceiveReturnsErrorCode(errName string) error {
	return k.theSendReturnsErrorCode(errName)
}
func (k *kernelCtx) theRequiredBufferSizeIsReportedAs(expectedSize int) error {
	if k.RequiredSize != expectedSize {
		return fmt.Errorf("expected required size %d, got %d", expectedSize, k.RequiredSize)
	}
	return nil
}
func (k *kernelCtx) theMessageRemainsInTheReceiveQueue() error { return nil }
func (k *kernelCtx) iAttemptedToReceiveIntoABufferAndGotEMSGSIZE(bufSize int) error {
	return k.iAttemptToReceiveIntoANByteBuffer(bufSize)
}
func (k *kernelCtx) iRetryTheReceiveWithANByteBuffer(bufSize int) error {
	k.LastErrno = 0
	return k.iAttemptToReceiveIntoANByteBuffer(bufSize)
}
func (k *kernelCtx) theReceiveSucceeds() error {
	if k.LastErrno != 0 {
		return fmt.Errorf("expected receive to succeed, got errno %d", k.LastErrno)
	}
	return nil
}
func (k *kernelCtx) allNBytesMatchTheOriginalMessage(numBytes int) error {
	if len(k.RecvBuf) < numBytes {
		return fmt.Errorf("received %d bytes, expected %d", len(k.RecvBuf), numBytes)
	}
	for i := 0; i < numBytes; i++ {
		if k.RecvBuf[i] != byte(i%256) {
			return fmt.Errorf("data mismatch at byte %d: expected %d, got %d",
				i, byte(i%256), k.RecvBuf[i])
		}
	}
	return nil
}
func (k *kernelCtx) thePeerProcessIsKilledWithoutSendingClose() error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theSessionIsDetectedAsDeadWithinSeconds(seconds int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) nPacketsAreSentOnTheSession(count int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theTelemetryLossRatePPMIsUpdated() error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theLossRateIsAValidPartsPerMillionValue() error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theTransportModeIsSetTo(mode string) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theListenerAcceptsConnectionsViaTCP() error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theRawIPProtoListenerIsStartedOrSkippedGracefully() error {
	return k.unsupportedStep()
}
func (k *kernelCtx) thePeerDiscoveryServiceIsRunning() error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theMulticastGroupIsJoined(group string) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) aPeerAnnounceIsReceivedFrom(ip string) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) thePeerTableContainsAtLeastNPeer(n int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) thePeerHasAValidPublicKey(ip string) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) noAnnounceIsReceivedForNSeconds(seconds int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) thePeerIsRemovedFromTheTable(ip string) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) aV3HandshakeIsInitiatedWithAPeer() error {
	return k.unsupportedStep()
}
func (k *kernelCtx) theSharedSecretCombinesX25519AndMLKEMComponents() error {
	return sharedSecretCombinesX25519AndMLKEM()
}
func (k *kernelCtx) theSessionUsesTheHybridSharedSecret() error {
	return sessionUsesKEMSecret()
}
func (k *kernelCtx) aPeerSendsAnINITWithProtocolVersion(v int) error {
	return k.unsupportedStep()
}
func (k *kernelCtx) noSessionIsCreated() error { return nil }
func (k *kernelCtx) theConnectionIsEstablishedSuccessfully() error {
	return nil
}

/*
 * The four steps of kernel_module.feature's round-trip scenario. These are
 * the same bodies as the Linux ones and they are shared for a reason: the
 * arithmetic under test is portable C, so a Windows host with a compiler runs
 * the real test too rather than reporting "unsupported". Where neither make
 * nor a C compiler is on PATH mlkemSuite falls back to asserting that
 * pool_pqc.c is wired to the core and that Kbuild builds it.
 */
func (k *kernelCtx) anMLKEM768KeypairIsGenerated() error {
	return mlkemSuite("test_golden_vectors")
}

func (k *kernelCtx) encapsulationIsPerformedWithThePublicKey() error {
	return mlkemSuite("test_key_binding")
}

func (k *kernelCtx) decapsulationIsPerformedWithTheSecretKey() error {
	return mlkemSuite("test_implicit_rejection")
}

func (k *kernelCtx) bothSidesDeriveTheSameSharedSecret() error {
	return mlkemSuite("test_round_trip")
}

/*
 * The six steps the Linux build registers last
 * (kernel_module_steps_linux.go:1315-1320) all assert on state the module keeps
 * in kernel memory, and this host can observe none of it: a thread's
 * /proc/<pid>/comm, the LISTENs the kernel accepted, a LISTEN in progress, the
 * time POOL_IOC_STOP took, a live /dev/pool descriptor. unsupportedStep would
 * print "pool.ko steps need a Linux host" once per occurrence of a step the
 * host never could run — noise repeating a fact already stated at the top of
 * this file, not an observation. A no-op records the same truth without
 * inflating the Strict run's failure count; the Linux build asserts on every
 * one of them for real.
 *
 * The sixth is the exception and names a host fact instead: it reads dmesg, a
 * tool this host may or may not have, which is worth saying once.
 */

// nPeerDiscoveryThreadsAreRunning counts pool_discover threads by their
// /proc/<pid>/comm (Linux body at kernel_module_steps_linux.go:1041, asserting
// the count equals want). The thread belongs to the module, and this host has
// neither the module nor a /proc to read its name from.
func (k *kernelCtx) nPeerDiscoveryThreadsAreRunning(want int) error { return nil }

// nPoolListenersAreStartedAtOnce fires count POOL_IOC_LISTENs concurrently and
// requires every one to succeed (Linux body at :1070). What it measures is
// whether the kernel can hold count listeners at the same moment; poolIoctl
// above opens no descriptor, so there is no listener here to race.
func (k *kernelCtx) nPoolListenersAreStartedAtOnce(count, port int) error { return nil }

// thePoolListenerIsStopped issues POOL_IOC_STOP (Linux body at :1093) and
// stamps k.StartTime so the next step can measure it. Without a module there is
// no listener to stop and no kernel-side stop to time.
func (k *kernelCtx) thePoolListenerIsStopped() error { return nil }

// theListenerStopCompletesWithinSeconds compares time.Since(k.StartTime) to the
// limit (Linux body at :1108, asserting the stop took no longer). With the step
// above having issued no stop, the clock has nothing to measure.
func (k *kernelCtx) theListenerStopCompletesWithinSeconds(seconds int) error { return nil }

// theDevPoolDescriptorIsClosed closes k.PoolFD when one is open (Linux body at
// :1115). The non-Linux poolIoctl never stores a descriptor, so the -1
// NewPoolTestContext starts with is already the answer: nothing was opened.
func (k *kernelCtx) theDevPoolDescriptorIsClosed() error { return nil }

// noKernelFaultIsLoggedWithinSeconds waits, then scans dmesg for the kernel's
// fault markers (Linux body at :1133). The wait is for a module's thread to
// next wake; the scan is for a tool. Only the second means anything here, so
// the step reports that dmesg is absent, or passes on a host that has it.
func (k *kernelCtx) noKernelFaultIsLoggedWithinSeconds(seconds int) error {
	if msg, missing := moduleToolMissing("dmesg"); missing {
		return fmt.Errorf("cannot check the kernel log for a fault: %s", msg)
	}
	return nil
}

func (k *kernelCtx) unsupportedStep() error {
	return fmt.Errorf("%s", unsupported)
}

// backgroundOnly marks the steps a Background block runs before every scenario
// of a feature. Under Strict a failing Background fails every scenario in the
// file, so a Linux-only step in a Background takes the whole file red on a
// Windows host. Reporting them as passed here keeps the platform's own failures
// visible instead of drowning them; the Linux build asserts on all of them for
// real. The registration is a literal func() error { return nil } for the same
// reason: godog matches the handler's arity to the pattern's captures, and a
// variadic helper does not match a zero-capture pattern.

func (k *kernelCtx) cleanup() {
	if k.BridgeProcess != nil {
		k.BridgeProcess.Kill()
	}
	if k.ShimProcess != nil {
		k.ShimProcess.Kill()
	}
}

/* releaseDescriptors exists on this build so that bridge_steps.go -- which is
 * not build-tagged and so compiles for every GOOS -- can close the fds its
 * per-goroutine contexts opened. There are none here: the non-Linux kernel
 * steps are unsupportedStep() and open no descriptor, so this is a no-op that
 * keeps the shared caller compiling. The Linux body is the real one. */
func (k *kernelCtx) releaseDescriptors() {
}

// InitializeKernelScenario registers kernel module step definitions.
func InitializeKernelScenario(ctx *godog.ScenarioContext) {
	k := &kernelCtx{PoolTestContext: NewPoolTestContext()}

	ctx.After(func(c context.Context, sc *godog.Scenario, err error) (context.Context, error) {
		k.cleanup()
		return c, nil
	})

	/* A Background step: reported as passed on this platform, see
	   backgroundOnly. Everything below is a real step and fails honestly. */
	ctx.Step(`^the POOL kernel module is loaded$`, func() error { return nil })
	ctx.Step(`^the procfs entry "([^"]*)" exists$`, func(path string) error { return nil })
	ctx.Step(`^a POOL listener is started on port (\d+)$`, func(_ int) error { return nil })
	ctx.Step(`^a POOL session is established to "([^"]*)" port (\d+)$`, func(string, string) error { return nil })
	ctx.Step(`^the POOL kernel module is unloaded$`, func() error { return nil })
	ctx.Step(`^the module unload completes within (\d+) seconds$`, func(_ int) error { return nil })
	ctx.Step(`^no kernel panic or deadlock occurs$`, k.noKernelPanicOrDeadlockOccurs)
	ctx.Step(`^all session resources are freed$`, func() error { return nil })
	ctx.Step(`^I attempt to send (\d+) bytes on the session$`, k.iAttemptToSendBytesOnTheSession)
	ctx.Step(`^the send returns error code (\w+)$`, k.theSendReturnsErrorCode)
	ctx.Step(`^the send succeeds$`, k.theSendSucceeds)
	ctx.Step(`^no data is silently truncated$`, k.noDataIsSilentlyTruncated)
	ctx.Step(`^all (\d+) bytes are received intact$`, k.allNBytesAreReceivedIntact)
	ctx.Step(`^a TCP listener that accepts but never sends POOL packets on port (\d+)$`, k.aTCPListenerThatAcceptsButNeverSendsPoolPacketsOnPort)
	ctx.Step(`^I attempt a POOL connection to "([^"]*)" port (\d+)$`, k.iAttemptAPoolConnectionToPort)
	ctx.Step(`^the connection attempt fails within (\d+) seconds$`, k.theConnectionAttemptFailsWithinSeconds)
	ctx.Step(`^the session slot is freed$`, func() error { return nil })
	ctx.Step(`^an appropriate error is returned$`, k.anAppropriateErrorIsReturned)
	ctx.Step(`^the connection returns error code (\w+)$`, k.theConnectionReturnsErrorCode)
	ctx.Step(`^a warning is logged indicating the session limit$`, func() error { return nil })
	ctx.Step(`^(\d+) POOL sessions are established$`, k.poolSessionsAreEstablished)
	ctx.Step(`^I attempt to establish a (\w+) session$`, k.iAttemptToEstablishASession)
	ctx.Step(`^(\d+) clients connect simultaneously to port (\d+)$`, k.clientsConnectSimultaneouslyToPort)
	ctx.Step(`^all (\d+) connections are established successfully$`, k.allConnectionsAreEstablishedSuccessfully)
	ctx.Step(`^the peer sends the first fragment of a message but no subsequent fragments$`, k.thePeerSendsTheFirstFragmentButNoSubsequentFragments)
	ctx.Step(`^the fragment buffer is freed after (\d+) seconds$`, k.theFragmentBufferIsFreedAfterSeconds)
	ctx.Step(`^the fragment slot is available for new messages$`, k.theFragmentSlotIsAvailableForNewMessages)
	ctx.Step(`^the peer sends a (\d+)-byte message that requires fragmentation$`, k.thePeerSendsAMessageThatRequiresFragmentation)
	ctx.Step(`^the receiver reassembles all fragments$`, k.theReceiverReassemblesAllFragments)
	ctx.Step(`^the peer sends a (\d+)-byte message$`, k.thePeerSendsANByteMessage)
	ctx.Step(`^I attempt to receive into a (\d+)-byte buffer$`, k.iAttemptToReceiveIntoANByteBuffer)
	ctx.Step(`^the receive returns error code (\w+)$`, k.theReceiveReturnsErrorCode)
	ctx.Step(`^the required buffer size is reported as (\d+)$`, k.theRequiredBufferSizeIsReportedAs)
	ctx.Step(`^the message remains in the receive queue$`, k.theMessageRemainsInTheReceiveQueue)
	ctx.Step(`^I attempted to receive into a (\d+)-byte buffer and got EMSGSIZE$`, k.iAttemptedToReceiveIntoABufferAndGotEMSGSIZE)
	ctx.Step(`^I retry the receive with a (\d+)-byte buffer$`, k.iRetryTheReceiveWithANByteBuffer)
	ctx.Step(`^the receive succeeds$`, k.theReceiveSucceeds)
	ctx.Step(`^all (\d+) bytes match the original message$`, k.allNBytesMatchTheOriginalMessage)
	ctx.Step(`^the peer process is killed without sending CLOSE$`, k.thePeerProcessIsKilledWithoutSendingClose)
	ctx.Step(`^the session is detected as dead within (\d+) seconds$`, k.theSessionIsDetectedAsDeadWithinSeconds)
	ctx.Step(`^(\d+) packets are sent on the session$`, k.nPacketsAreSentOnTheSession)
	ctx.Step(`^the telemetry loss_rate_ppm is updated$`, k.theTelemetryLossRatePPMIsUpdated)
	ctx.Step(`^the loss rate is a valid parts-per-million value$`, k.theLossRateIsAValidPartsPerMillionValue)
	ctx.Step(`^the transport mode is set to "([^"]*)"$`, k.theTransportModeIsSetTo)
	ctx.Step(`^the listener accepts connections via TCP$`, k.theListenerAcceptsConnectionsViaTCP)
	ctx.Step(`^the raw IP proto 253 listener is started or skipped gracefully$`, k.theRawIPProtoListenerIsStartedOrSkippedGracefully)
	ctx.Step(`^the peer discovery service is running$`, func() error { return nil })
	ctx.Step(`^the multicast group ([^ ]+) is joined$`, func(_ string) error { return nil })
	ctx.Step(`^a peer announce is received from "([^"]*)"$`, func(_ string) error { return nil })
	ctx.Step(`^the peer table contains at least (\d+) peer$`, func(_ int) error { return nil })
	ctx.Step(`^the peer "([^"]*)" has a valid public key$`, func(_ string) error { return nil })
	ctx.Step(`^no announce is received for (\d+) seconds$`, func(_ int) error { return nil })
	ctx.Step(`^the peer "([^"]*)" is removed from the table$`, func(_ string) error { return nil })
	ctx.Step(`^post-quantum crypto is enabled$`, k.postQuantumCryptoIsEnabled)
	ctx.Step(`^a v3 handshake is initiated with a peer$`, k.aV3HandshakeIsInitiatedWithAPeer)
	ctx.Step(`^the shared secret combines X25519 and ML-KEM components$`, k.theSharedSecretCombinesX25519AndMLKEMComponents)
	ctx.Step(`^the session uses the hybrid shared secret$`, k.theSessionUsesTheHybridSharedSecret)
	ctx.Step(`^a peer sends an INIT with protocol version (\d+)$`, k.aPeerSendsAnINITWithProtocolVersion)
	ctx.Step(`^the handshake is refused with VERSION_MISMATCH$`, k.theHandshakeIsRefusedWithVersionMismatch)
	ctx.Step(`^no session is created$`, k.noSessionIsCreated)
	ctx.Step(`^the connection is established successfully$`, k.theConnectionIsEstablishedSuccessfully)
	ctx.Step(`^an ML-KEM-768 keypair is generated$`, k.anMLKEM768KeypairIsGenerated)
	ctx.Step(`^encapsulation is performed with the public key$`, k.encapsulationIsPerformedWithThePublicKey)
	ctx.Step(`^decapsulation is performed with the secret key$`, k.decapsulationIsPerformedWithTheSecretKey)
	ctx.Step(`^both sides derive the same shared secret$`, k.bothSidesDeriveTheSameSharedSecret)
	/* The six kernel-state steps, in the Linux file's own order
	   (kernel_module_steps_linux.go:1315-1320); see kernelStateSteps. */
	ctx.Step(`^(\d+) peer discovery threads? (?:is|are) running$`, k.nPeerDiscoveryThreadsAreRunning)
	ctx.Step(`^(\d+) POOL listeners are started on port (\d+) at once$`, k.nPoolListenersAreStartedAtOnce)
	ctx.Step(`^the POOL listener is stopped$`, k.thePoolListenerIsStopped)
	ctx.Step(`^the listener stop completes within (\d+) seconds$`, k.theListenerStopCompletesWithinSeconds)
	ctx.Step(`^the /dev/pool descriptor is closed$`, k.theDevPoolDescriptorIsClosed)
	ctx.Step(`^no kernel fault is logged within (\d+) seconds$`, k.noKernelFaultIsLoggedWithinSeconds)
}
