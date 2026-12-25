package steps

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

/*
 * Declarations shared by the platform-specific step files.
 *
 * kernel_module_steps_linux.go / kernel_module_steps_windows.go and
 * shim_steps_linux.go / shim_steps_windows.go are split because the Linux
 * bodies talk to pool.ko through raw syscalls (syscall.SYS_IOCTL,
 * syscall.SYS_FCNTL, syscall.SYS_POLL, syscall.Handle) that have no Windows
 * equivalent. Everything below is portable, so it lives here once and both
 * builds link against it.
 */

const (
	poolDevPath      = "/dev/pool"
	poolIOCMagic     = 'P'
	poolIOCListen    = 1
	poolIOCConnect   = 2
	poolIOCSend      = 3
	poolIOCRecv      = 4
	poolIOCSessions  = 5
	poolIOCCloseSess = 6
	poolIOCStop      = 7
	/* POOL_MAX_SESSIONS, common/pool_proto.h and linux/pool.h. The harness
	   iterates it to drain the module's table; see closeSessionsOnDevice. */
	poolMaxSessions = 64
	errnoENOKEY      = syscall.Errno(126) // Linux ENOKEY
)

// poolConnectReq matches struct pool_connect_req in linux/pool.h (56 bytes;
// abi_test.go pins the size).
type poolConnectReq struct {
	PeerAddr    [16]byte
	PeerPort    uint16
	AddrFamily  uint8
	PoolVersion uint8
	Flags       uint8 // POOL_CONNECT_*
	Reserved    [3]byte
	ExpectAddr  [32]byte
}

// POOL_CONNECT_ANY_PEER, linux/pool.h: accept whichever identity the server
// proves. Without it, or an ExpectAddr, the module refuses the connect
// (EDESTADDRREQ).
const poolConnectAnyPeer = 0x01

/* newPoolConnectReq builds a CONNECT to ipStr:port. expect is the 32-byte
 * POOL address the server must prove; nil means any identity
 * (POOL_CONNECT_ANY_PEER), which the caller asks for by passing nil. */
func newPoolConnectReq(ipStr string, port uint16, expect []byte) (poolConnectReq, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return poolConnectReq{}, fmt.Errorf("invalid IP: %s", ipStr)
	}
	req := poolConnectReq{PeerPort: port}
	if expect == nil {
		req.Flags = poolConnectAnyPeer
	} else if len(expect) != len(req.ExpectAddr) {
		return poolConnectReq{}, fmt.Errorf("a POOL address is %d bytes, not %d",
			len(req.ExpectAddr), len(expect))
	} else {
		copy(req.ExpectAddr[:], expect)
	}
	if ip4 := ip.To4(); ip4 != nil {
		req.AddrFamily = syscall.AF_INET
		req.PeerAddr[10] = 0xff
		req.PeerAddr[11] = 0xff
		copy(req.PeerAddr[12:], ip4)
	} else {
		req.AddrFamily = syscall.AF_INET6
		copy(req.PeerAddr[:], ip.To16())
	}
	return req, nil
}

func findPoolctl() (string, error) {
	p := repoFile("linux/poolctl")
	if info, err := os.Stat(p); err == nil && !info.IsDir() {
		return p, nil
	}
	return exec.LookPath("poolctl")
}

func iow(magic, nr, size uintptr) uintptr {
	return (1 << 30) | (magic << 8) | nr | (size << 16)
}

/* poolIoctlNone matches POOL_IOC_NONE(n): an ioctl with no argument at all.
 * _IOC encodes neither direction nor size for those, so the request number is
 * just the magic and the nr. Wrapping one as _IOW('P', n, uint32_t) yields a
 * different number and the module's switch falls through to -ENOTTY.
 *
 * Its only caller is poolIOCStopIssued, in kernel_module_steps_linux.go, which
 * is where the ioctl it needs lives for the same reason.
 *
 * The name is poolIoctlNone rather than io because the package also imports
 * the standard io for MultiWriter, and a package-level function shadows a
 * package name only inside its own file -- which is exactly the ambiguity Go
 * rejects when both are in scope. */
func poolIoctlNone(magic, nr uintptr) uintptr {
	return (magic << 8) | nr
}

/* iorw matches POOL_IOC_RW, i.e. _IOWR on Linux and POOL_IOC_ENC(3U,...) in
   common/pool_win_compat.h's own encoding -- dir 3, not iow's 1.

   Every call site used iow for POOL_IOC_RECV, so the request number the test
   handed the ioctl was POOL_IOC_W(4, struct pool_recv_req) while the module's
   switch matched POOL_IOC_RW(4, ...). The numbers differ only in the direction
   field, so the switch fell through to -ENOTTY and the step reported
   "inappropriate ioctl for device" for a request the module does implement.
   Nothing else in the header is _IOWR except SESSIONS, CHANNEL and the two
   identity requests, none of which the steps reach by number. */
func iorw(magic, nr, size uintptr) uintptr {
	return (3 << 30) | (magic << 8) | nr | (size << 16)
}

// poolSendReq matches struct pool_send_req in linux/pool.h (24 bytes).
// poolSendReq matches struct pool_send_req in linux/pool.h: flags is a
// uint16_t, and POOL_FLAG_PARTIAL is 1<<10, which a uint8 would truncate.
type poolSendReq struct {
	SessionIdx uint32
	Channel    uint8
	Flags      uint16
	Reserved   uint16
	Len        uint32
	DataPtr    uint64
}

// poolRecvReq matches struct pool_recv_req in linux/pool.h (24 bytes). Len is
// in: buffer size, out: bytes received — the same layout the shim uses.
type poolRecvReq struct {
	SessionIdx uint32
	Channel    uint8
	Flags      uint8
	Reserved   uint16
	Len        uint32
	DataPtr    uint64
}

/* poolSessionList matches struct pool_session_list in linux/pool.h (24
 * bytes). Count is out-only and only meaningful when the ioctl returns 0;
 * MaxSessions is in and the module clamps it to POOL_MAX_SESSIONS. InfoPtr
 * must address MaxSessions entries: the module copies one per active session
 * there, so a nil pointer is EFAULT as soon as any session exists. InfoSize
 * must be sizeof(struct pool_session_info) or the module answers EINVAL --
 * which is what a mirror left behind by a layout change gets. Use
 * listPoolSessions rather than filling one by hand. */
type poolSessionList struct {
	Count       uint32
	MaxSessions uint32
	InfoPtr     uint64
	InfoSize    uint32
	Reserved    uint32
}

/* poolSessionInfo matches struct pool_session_info in linux/pool.h (184
 * bytes; the offsets in abi_test.go are gcc's for that struct). Telemetry is
 * struct pool_telemetry kept opaque: it is 4-byte aligned, so it sits at
 * offset 76, straight after RekeyCount. */
type poolSessionInfo struct {
	Index        uint32
	PeerAddr     [16]byte
	PeerPort     uint16
	AddrFamily   uint8
	State        uint8
	SessionID    [16]byte
	BytesSent    uint64
	BytesRecv    uint64
	PacketsSent  uint64
	PacketsRecv  uint64
	RekeyCount   uint32
	Telemetry    [56]byte
	PeerNodeAddr [32]byte
	PeerKelSn    uint64
	Role         uint8
	Transport    uint8
	ServicePort  uint16
	Owned        uint8
	Reserved     [3]byte
}

// kernelCtx is shared by the Linux and Windows step files, so the fields both
// builds need live here. SessionFD is the /dev/pool descriptor the established
// session was made on (Linux only); PoolTestContext.SessionIdx is the slot,
// which the module reports independently of any descriptor.
type kernelCtx struct {
	*PoolTestContext
	SessionFD  int
	dummyLn    net.Listener
	dummyConns []net.Conn
	simCtxs    []*kernelCtx
	ctxMu      sync.Mutex
}

type shimCtx struct {
	*PoolTestContext
	shimCmd      *exec.Cmd
	serverCmd    *exec.Cmd
	clientCmd    *exec.Cmd
	clientStdin  io.WriteCloser
	serverConn   net.Conn
	shimSockFD   int
	sendData     []byte
	recvData     []byte
	pollResult   int
	pollRevents  int16
	callDuration time.Duration

	// shimSourceOnly is set when libpool_shim.so could not be found but its
	// source could: the scenario then asserts on shim/pool_shim.c rather than
	// on a loaded object, and says so in the failure text.
	shimSourceOnly bool
}

// shimLibPath resolves libpool_shim.so. POOL_SHIM_PATH wins; otherwise the
// in-tree build (shim/libpool_shim.so, or .dll on Windows) is used, because
// that is what `make -C shim` produces and what the steps actually exercise.
// /usr/lib/libpool_shim.so is the installed location and is the last resort:
// reporting it as "not found" on a host that has simply never run `make install`
// said nothing about the tree.
func shimLibPath() string {
	if p := os.Getenv("POOL_SHIM_PATH"); p != "" {
		return p
	}
	names := []string{"shim/libpool_shim.so"}
	if runtime.GOOS == "windows" {
		names = []string{"shim/libpool_shim.dll", "shim/libpool_shim.so"}
	}
	for _, n := range names {
		if p := repoFile(n); fileExists(p) {
			return p
		}
	}
	return "/usr/lib/libpool_shim.so"
}

/*
shimSourcePath locates the shim's *source*. The binary needs a toolchain the

	BDD host may not have (libpool_shim.so links dlfcn.h, which MinGW does not
	ship), so the steps that only need to know what the shim *does* read
	shim/pool_shim.c instead of reporting "shim not found".
*/
func shimSourcePath() string {
	for _, n := range []string{"shim/pool_shim.c", "common/pool_shim.c"} {
		if p := repoFile(n); fileExists(p) {
			return p
		}
	}
	return "shim/pool_shim.c"
}

// shimIsBuilt reports whether the shared object actually exists. It is the
// difference between "the shim is wired up" and "the shim could be wired up".
func shimIsBuilt() bool {
	p := shimLibPath()
	return p != "/usr/lib/libpool_shim.so" && fileExists(p)
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

/* The source files a step may assert against, resolved once.
 *
 * Several steps name a list of candidate files because the same behaviour is
 * implemented in more than one place (the shim, the kernel, the bridge).
 * assertAnySourceContains returns an error only when *none* of them matches,
 * so a list carrying paths that do not exist is harmless — until every
 * remaining path is also wrong, and then the message blames the wrong thing.
 *
 * linux/pool_sock.c and common/pool_shim.c were both removed from the tree and
 * every step that named them failed with "none of [...] contains X" as though
 * the implementation were missing. The lists below are the corrected ones. */
var (
	// shimSources are the files that implement the LD_PRELOAD shim.
	shimSources = []string{"shim/pool_shim.c"}

	// sockSources are the files that resolve and route socket addresses.
	sockSources = []string{
		"linux/pool_net.c",
		"linux/pool_session.c",
		"linux/pool_internal.h",
		"bridge/pool_bridge.c",
		"windows/pool_win_platform.c",
	}

	// addrHelperSources are the files that define the v4-mapped helpers.
	addrHelperSources = []string{
		"linux/pool.h",
		"linux/pool_net.c",
		"common/pool_proto.h",
	}
)

// existingSources filters a candidate list down to the files that are actually
// present, so a failure message names the files that were checked.
func existingSources(cands []string) []string {
	var out []string
	for _, c := range cands {
		if fileExists(repoFile(c)) {
			out = append(out, c)
		}
	}
	return out
}

// shimSourceBody returns the shim's source text, or an error naming what was
// looked for.
func shimSourceBody() (string, error) {
	for _, c := range shimSources {
		if p := repoFile(c); fileExists(p) {
			data, err := repoReadFileNL(p)
			if err != nil {
				return "", err
			}
			return string(data), nil
		}
	}
	return "", fmt.Errorf("no shim source found (looked for %s)",
		strings.Join(shimSources, ", "))
}

/*
splitIOVecList splits the quoted list a `... containing "A", "B", and "C"` step
spells into its parts, preserving each part verbatim.

strings.Fields is not enough: the middle element of
`"Hello", ", ", and "POOL"` is itself punctuation, and splitting on whitespace
then trimming `",` turns it into the empty string and drops it — so a 3-element
iovec was reported as 2 parts and the arity check failed on a scenario that had
spelled three. Quoted runs are matched first, in order; anything between them (a
comma, the word "and") is a separator.
*/
func splitIOVecList(list string) []string {
	var parts []string
	for _, m := range regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`).
		FindAllStringSubmatch(list, -1) {
		parts = append(parts, m[1])
	}
	if len(parts) > 0 {
		return parts
	}
	// No quoted form: fall back to whitespace-separated bare words.
	for _, f := range strings.Fields(list) {
		f = strings.Trim(f, `",`)
		if f != "" && f != "and" {
			parts = append(parts, f)
		}
	}
	return parts
}

func errnoOf(err error) syscall.Errno {
	if e, ok := err.(syscall.Errno); ok {
		return e
	}
	return syscall.Errno(0)
}

/*
sharedIPv6TestContext is the IPv6 context InitializeIPv6Scenario publishes, so
the shim initialiser can hand it the session context it creates.

The two contexts are built in different initialisers. Sharing the pointer is
what makes `I call writev() with N iovec segments` and `all data is transmitted
over POOL` describe one session instead of two. It is assigned once, at
initialisation, before the ScenarioInitializer runs — the shim initialiser runs
first and would otherwise read a nil.
*/
var sharedIPv6TestContext = NewIPv6TestContext()

// withSharedShimCtx publishes s on the godog context for any step that takes a
// context.Context as its first argument.
func withSharedShimCtx(c context.Context, s *shimCtx) context.Context {
	return context.WithValue(c, shimCtxKey{}, s)
}

type shimCtxKey struct{}
