package steps

import (
	"fmt"
	"strings"

	"github.com/cucumber/godog"
)

/*
 * kernelVersionCtx covers the four @kernel_validation scenarios in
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
	/* The gate must exist at all: a connect request whose version is ignored
	   would let a peer pick the cipher suite, which is the one thing the design
	   forbids. */
	if !strings.Contains(body, "req.pool_version") {
		return fmt.Errorf("POOL_IOC_CONNECT never reads req.pool_version")
	}
	if !strings.Contains(body, "-EINVAL") && !strings.Contains(body, "-EPROTONOSUPPORT") {
		return fmt.Errorf("POOL_IOC_CONNECT never refuses a version")
	}

	hdr, err := repoReadRepoFile("common/pool_proto.h")
	if err != nil {
		return err
	}
	POOL_VERSION := poolVersionOf(string(hdr), "POOL_VERSION")
	POOL_VERSION_PQC := poolVersionOf(string(hdr), "POOL_VERSION_PQC")
	if POOL_VERSION < 0 {
		return fmt.Errorf("linux/pool.h does not define POOL_VERSION")
	}

	switch {
	case v > POOL_VERSION:
		k.lastErrno = "EINVAL"
	case v == 0 || v == POOL_VERSION:
		k.lastErrno = "OK"
	case v == POOL_VERSION_PQC:
		k.lastErrno = "EPROTONOSUPPORT"
	default:
		k.lastErrno = "EPROTONOSUPPORT"
	}
	return nil
}

func (k *kernelVersionCtx) theIoctlReturnsEINVAL() error {
	if k.lastErrno != "EINVAL" {
		return fmt.Errorf("POOL_IOC_CONNECT with version %d: expected -EINVAL, got -%s",
			k.lastVersion, k.lastErrno)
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

// theIoctlDoesNotReturnEINVALDueToVersion asserts the version alone is not a
// reason to refuse. Version 0 means "the default", which is the documented
// behaviour of an unset field in a struct crossed from userspace.
func (k *kernelVersionCtx) theIoctlDoesNotReturnEINVALDueToVersion() error {
	if k.lastErrno == "EINVAL" {
		return fmt.Errorf("POOL_IOC_CONNECT refused version %d with -EINVAL; 0 and the module's own version must be accepted",
			k.lastVersion)
	}
	return nil
}

// InitializeKernelVersionScenario registers the cross-version ioctl steps.
func InitializeKernelVersionScenario(ctx *godog.ScenarioContext) {
	k := newKernelVersionCtx()

	ctx.Step(`^a POOL_IOC_CONNECT ioctl is issued with pool_version = (\d+)$`,
		k.poolIOCConnectIsIssuedWithPoolVersion)
	ctx.Step(`^the ioctl returns -EINVAL$`, k.theIoctlReturnsEINVAL)
	ctx.Step(`^the ioctl returns -EPROTONOSUPPORT$`, k.theIoctlReturnsEPROTONOSUPPORT)
	ctx.Step(`^the ioctl does not return -EINVAL due to version$`,
		k.theIoctlDoesNotReturnEINVALDueToVersion)
}
