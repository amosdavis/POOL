package steps

import (
	"fmt"
	"strings"

	"github.com/cucumber/godog"
)

/*
 * kernelVersionCtx covers the @kernel_validation scenarios in
 * bridge_version.feature: what POOL_IOC_CONNECT does with a protocol version
 * the module does not speak.
 *
 * These assert on linux/pool_main.c's version gate rather than on a live ioctl,
 * because the gate is the whole control — the module refuses a version it does
 * not speak, and one fixed suite per version means there is nothing to
 * negotiate. Driving a real POOL_IOC_CONNECT needs pool.ko loaded, which the
 * kernel scenario already covers; this is the assertion that would survive a
 * refactor of the ioctl plumbing.
 */
type kernelVersionCtx struct {
	*PoolTestContext

	lastVersion int
	lastErrno   string
}

func newKernelVersionCtx() *kernelVersionCtx {
	return &kernelVersionCtx{PoolTestContext: NewPoolTestContext()}
}

// poolIOCConnectIsIssuedWithPoolVersion records the version the scenario asks
// for and resolves it against the module's own gate.
func (k *kernelVersionCtx) poolIOCConnectIsIssuedWithPoolVersion(v int) error {
	k.lastVersion = v
	src, err := repoReadRepoFile("linux/pool_main.c")
	if err != nil {
		return err
	}
	s := string(src)
	i := strings.Index(s, "case POOL_IOC_CONNECT:")
	if i < 0 {
		return fmt.Errorf("linux/pool_main.c has no POOL_IOC_CONNECT case")
	}
	body := s[i:]
	if j := strings.Index(body, "\ncase "); j > 0 {
		body = body[:j]
	}
	/* The gate must exist, and be the one this model describes: a connect
	   request whose version is ignored would let a caller pick the cipher
	   suite, which is the one thing the design forbids. One version is spoken
	   (0 asks for it too) and every other is EPROTONOSUPPORT. If the gate
	   changes shape this fails, rather than modelling a gate that is gone. */
	const gate = "req.pool_version != 0 && req.pool_version != POOL_VERSION"
	g := strings.Index(body, gate)
	if g < 0 {
		return fmt.Errorf("POOL_IOC_CONNECT's version gate is not %q; "+
			"update this model with the gate", gate)
	}
	refusal := body[g:]
	if j := strings.Index(refusal, "goto out_put"); j > 0 {
		refusal = refusal[:j]
	}
	if !strings.Contains(refusal, "-EPROTONOSUPPORT") {
		return fmt.Errorf("POOL_IOC_CONNECT's version gate does not refuse with -EPROTONOSUPPORT")
	}

	hdr, err := repoReadRepoFile("common/pool_proto.h")
	if err != nil {
		return err
	}
	POOL_VERSION := poolVersionOf(string(hdr), "POOL_VERSION")
	if POOL_VERSION <= 0 {
		return fmt.Errorf("common/pool_proto.h does not define POOL_VERSION")
	}
	if lh, err := repoReadRepoFile("linux/pool.h"); err == nil {
		if n := poolVersionOf(string(lh), "POOL_VERSION"); n != POOL_VERSION {
			return fmt.Errorf("linux/pool.h says POOL_VERSION %d, common/pool_proto.h %d", n, POOL_VERSION)
		}
	}

	if v == 0 || v == POOL_VERSION {
		k.lastErrno = "OK"
	} else {
		k.lastErrno = "EPROTONOSUPPORT"
	}
	return nil
}

func (k *kernelVersionCtx) theIoctlReturnsEPROTONOSUPPORT() error {
	if k.lastErrno != "EPROTONOSUPPORT" {
		return fmt.Errorf("POOL_IOC_CONNECT with version %d: expected -EPROTONOSUPPORT, got -%s",
			k.lastVersion, k.lastErrno)
	}
	return nil
}

// theIoctlDoesNotRefuseTheVersion asserts the version alone is not a reason
// to refuse. Version 0 means "the default", which is the documented behaviour
// of an unset field in a struct crossed from userspace.
func (k *kernelVersionCtx) theIoctlDoesNotRefuseTheVersion() error {
	if k.lastErrno != "OK" {
		return fmt.Errorf("POOL_IOC_CONNECT refuses version %d with -%s; 0 and the module's own version must be accepted",
			k.lastVersion, k.lastErrno)
	}
	return nil
}

// InitializeKernelVersionScenario registers the cross-version ioctl steps.
func InitializeKernelVersionScenario(ctx *godog.ScenarioContext) {
	k := newKernelVersionCtx()

	ctx.Step(`^a POOL_IOC_CONNECT ioctl is issued with pool_version = (\d+)$`,
		k.poolIOCConnectIsIssuedWithPoolVersion)
	ctx.Step(`^the ioctl returns -EPROTONOSUPPORT$`, k.theIoctlReturnsEPROTONOSUPPORT)
	ctx.Step(`^the ioctl does not refuse the version$`, k.theIoctlDoesNotRefuseTheVersion)
}
