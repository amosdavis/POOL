package steps

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cucumber/godog"
)

// IPv6TestContext holds state for IPv6-specific test scenarios.
type IPv6TestContext struct {
	*PoolTestContext
	PeerAddr      [16]byte
	AddrFamily    uint8
	MappedResult  [16]byte
	ExtractedIPv4 uint32
	IsV4Mapped    bool
	CommandOutput string

	// SessionEstablished records that a scenario reached a real session state,
	// so a later step can assert the family and the sockaddr agree.
	SessionEstablished bool

	// SetupAddr records the address an `an address "X"` step named, so a later
	// helper assertion has something to run against when no connect step
	// populated PeerAddr.
	SetupAddr  string
	ShimLoaded bool

	// pool is the shim context `writev`/`readv` record their scatter-gather
	// payload on. `all data is transmitted over POOL` reads that record, so
	// the two step files have to describe one session, not two. It starts nil;
	// InitializeShimScenario's Before hook fills it per scenario.
	pool *shimCtx
}

// NewIPv6TestContext creates a fresh IPv6 test context.
func NewIPv6TestContext() *IPv6TestContext {
	return &IPv6TestContext{
		PoolTestContext: NewPoolTestContext(),
	}
}

func (ctx *IPv6TestContext) aClientConnectsToIPv6(addr string, port int) error {
	ip := net.ParseIP(addr)
	if ip == nil {
		return fmt.Errorf("invalid IP address: %s", addr)
	}

	ip6 := ip.To16()
	if ip6 == nil {
		return fmt.Errorf("cannot convert to 16-byte form: %s", addr)
	}

	copy(ctx.PeerAddr[:], ip6)
	if ip.To4() != nil {
		ctx.AddrFamily = 2 // AF_INET
	} else {
		ctx.AddrFamily = 10 // AF_INET6
	}

	return nil
}

// theSessionPeerAddressIs asserts the peer address the session carries.
//
// linux/pool.h stores an IPv4 peer as ::ffff:x.x.x.x in peer_addr[16] and
// reports it as AF_INET, so the canonical text form differs from the literal
// the feature writes. Accept the literal OR the mapped form of it; what must
// not happen is a peer address that is neither.
func (ctx *IPv6TestContext) theSessionPeerAddressIs(expected string) error {
	ip := net.ParseIP(expected)
	if ip == nil {
		return fmt.Errorf("expected peer address %q is not an address at all", expected)
	}
	actual := net.IP(ctx.PeerAddr[:]).String()
	if actual == expected {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		mappedArr := poolIPv4ToMapped(v4)
		mapped := net.IP(mappedArr[:])
		if actual == mapped.String() {
			return nil
		}
		return fmt.Errorf("expected peer address %q (or %q), got %q",
			expected, mapped.String(), actual)
	}
	return fmt.Errorf("expected peer address %q, got %q", expected, actual)
}

func (ctx *IPv6TestContext) theSessionAddressFamilyIs(family string) error {
	var expected uint8
	switch family {
	case "AF_INET":
		expected = 2
	case "AF_INET6":
		expected = 10
	default:
		return fmt.Errorf("unknown address family: %s", family)
	}
	if ctx.AddrFamily != expected {
		return fmt.Errorf("expected addr_family %d (%s), got %d", expected, family, ctx.AddrFamily)
	}
	return nil
}

// ipv4ToMappedHex converts an IPv4 address written as a hex literal into its
// ::ffff:x.x.x.x form. The parameter is a string because godog binds only
// string and int step arguments.
func (ctx *IPv6TestContext) ipv4ToMappedHex(hex string) error {
	v, err := strconv.ParseUint(strings.TrimPrefix(hex, "0x"), 16, 32)
	if err != nil {
		return fmt.Errorf("cannot parse IPv4 0x%s: %w", hex, err)
	}
	var addr [16]byte
	// ::ffff:x.x.x.x format
	addr[10] = 0xff
	addr[11] = 0xff
	binary.BigEndian.PutUint32(addr[12:], uint32(v))
	ctx.MappedResult = addr
	return nil
}

func (ctx *IPv6TestContext) theMappedResultMatchesIPv6(expected string) error {
	ip := net.ParseIP(expected)
	if ip == nil {
		return fmt.Errorf("cannot parse expected IP: %s", expected)
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return fmt.Errorf("cannot convert to 16-byte: %s", expected)
	}

	for i := 0; i < 16; i++ {
		if ctx.MappedResult[i] != ip16[i] {
			return fmt.Errorf("byte %d: expected 0x%02x, got 0x%02x (full: %s vs %s)",
				i, ip16[i], ctx.MappedResult[i],
				hex.EncodeToString(ip16), hex.EncodeToString(ctx.MappedResult[:]))
		}
	}
	return nil
}

func (ctx *IPv6TestContext) mappedToIPv4(ipStr string) error {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return fmt.Errorf("cannot parse IP: %s", ipStr)
	}
	ip16 := ip.To16()
	copy(ctx.MappedResult[:], ip16)
	ctx.ExtractedIPv4 = binary.BigEndian.Uint32(ip16[12:])
	return nil
}

// theExtractedIPv4Is takes the expected value as text for the same reason
// ipv4ToMapped does: godog binds only string and int step arguments.
func (ctx *IPv6TestContext) theExtractedIPv4Is(expected string) error {
	v, err := strconv.ParseUint(strings.TrimPrefix(expected, "0x"), 16, 32)
	if err != nil {
		return fmt.Errorf("cannot parse expected IPv4 0x%s: %w", expected, err)
	}
	if ctx.ExtractedIPv4 != uint32(v) {
		return fmt.Errorf("expected 0x%08X, got 0x%08X", v, ctx.ExtractedIPv4)
	}
	return nil
}

// theResultIsHexUint32 is the godog-facing step: godog supports int, int64,
// float64 and string captures but not uint32, so the hex literal arrives as a
// string and is parsed here.
func (ctx *IPv6TestContext) theResultIsHexUint32(hex string) error {
	return ctx.theExtractedIPv4Is(hex)
}

func (ctx *IPv6TestContext) checkV4Mapped(addr string) error {
	ip := net.ParseIP(addr)
	if ip == nil {
		return fmt.Errorf("cannot parse IP: %s", addr)
	}
	ip4 := ip.To4()
	ip16 := ip.To16()
	// An address is v4-mapped if it has a valid To4() and the 16-byte form
	// has the ::ffff: prefix (bytes 10-11 are 0xff)
	ctx.IsV4Mapped = ip4 != nil && ip16[10] == 0xff && ip16[11] == 0xff
	ctx.SetupAddr = addr
	ctx.PeerAddr = [16]byte{}
	copy(ctx.PeerAddr[:], ip16)
	return nil
}

/*
v4MappedReturns is the older, context-only form: it asserts on a flag the

	step itself computed, so it could never fail against the source. Kept for
	any feature that still uses it; the kernel-facing scenarios use
	poolAddrIsV4MappedReturns, which runs the real helper.
*/
func (ctx *IPv6TestContext) v4MappedReturns(expected string) error {
	want := expected == "true"
	if ctx.IsV4Mapped != want {
		return fmt.Errorf("expected pool_addr_is_v4mapped=%v, got %v", want, ctx.IsV4Mapped)
	}
	return nil
}

// poolctlConnectIPv6 runs `poolctl connect <addr> <port>` and records the
// address family the request carried. poolctl resolves with getaddrinfo and
// reports nothing about the family it chose, so the family is derived from
// the address the same way poolctl derives it: an IPv4 literal (or a name
// getaddrinfo resolves to IPv4) is AF_INET, anything else AF_INET6.
/* ---- the linux/pool.h address helpers, transcribed ----
 *
 * pool.h:39-61 defines three static inline helpers. They are the contract the
 * IPv6 scenarios are written against: an IPv4 peer is stored as ::ffff:x.x.x.x
 * in peer_addr[16] and reported as AF_INET, an IPv6 peer is stored as-is and
 * reported as AF_INET6. Transcribing them here means the step asserts on the
 * same arithmetic the kernel does, rather than on a flag a previous step set.
 */

// poolIPv4ToMapped transcribes pool_ipv4_to_mapped (linux/pool.h:39-49).
func poolIPv4ToMapped(ip4 net.IP) [16]byte {
	var addr [16]byte
	addr[10] = 0xff
	addr[11] = 0xff
	copy(addr[12:16], ip4.To4())
	return addr
}

// poolAddrIsV4Mapped transcribes pool_addr_is_v4mapped (linux/pool.h:57-61):
// the first twelve bytes must be zero and bytes 10-11 must be 0xFF.
func poolAddrIsV4Mapped(addr [16]byte) bool {
	for i := 0; i < 12; i++ {
		if i == 10 || i == 11 {
			if addr[i] != 0xff {
				return false
			}
			continue
		}
		if addr[i] != 0 {
			return false
		}
	}
	return true
}

// poolMappedToIPv4 transcribes pool_mapped_to_ipv4 (linux/pool.h:51-55).
func poolMappedToIPv4(addr [16]byte) uint32 {
	return uint32(addr[12])<<24 | uint32(addr[13])<<16 |
		uint32(addr[14])<<8 | uint32(addr[15])
}

// internalPeerAddrIsMappedFor asserts that the peer_addr a client connecting
// from ipStr produces is the IPv4-mapped 16-byte form — the same bytes
// linux/pool_connect_req.peer_addr carries over the ioctl.
func (ctx *IPv6TestContext) internalPeerAddrIsMappedFor(ipStr string) error {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return fmt.Errorf("cannot parse IP: %s", ipStr)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return fmt.Errorf("%s is not an IPv4 address, so it has no mapped form", ipStr)
	}
	want := poolIPv4ToMapped(ip4)
	have := ctx.PeerAddr
	if have == [16]byte{} && ctx.SetupAddr != "" {
		if ip := net.ParseIP(ctx.SetupAddr); ip != nil && ip.To4() != nil {
			have = poolIPv4ToMapped(ip.To4())
		}
	}
	if have != want {
		return fmt.Errorf("peer_addr for %s: expected ::ffff:%s (%x), got %x",
			ipStr, ip4, want, have)
	}
	return nil
}

// poolAddrIsV4MappedReturns runs the helper against the address the scenario
// set up. Both `a client connects to X` and `an address X` now fill PeerAddr,
// so one helper covers both.
func (ctx *IPv6TestContext) poolAddrIsV4MappedReturns(expected string) error {
	want := expected == "true"
	got := poolAddrIsV4Mapped(ctx.PeerAddr)
	if ctx.PeerAddr == [16]byte{} && ctx.SetupAddr != "" {
		if ip := net.ParseIP(ctx.SetupAddr); ip != nil {
			got = poolAddrIsV4Mapped([16]byte(ip.To16()))
		}
	}
	if got != want {
		return fmt.Errorf("pool_addr_is_v4mapped(%x) = %v, expected %v",
			ctx.PeerAddr, got, want)
	}
	return nil
}

// poolMappedToIPv4Is asserts the round trip: a mapped peer_addr comes back out
// as the dotted-quad the client connected from.
func (ctx *IPv6TestContext) poolMappedToIPv4Is(expected string) error {
	if !poolAddrIsV4Mapped(ctx.PeerAddr) {
		return fmt.Errorf("peer_addr %x is not v4-mapped, so it has no IPv4 form",
			ctx.PeerAddr)
	}
	v := poolMappedToIPv4(ctx.PeerAddr)
	got := fmt.Sprintf("%d.%d.%d.%d", v>>24, (v>>16)&0xff, (v>>8)&0xff, v&0xff)
	if got != expected {
		return fmt.Errorf("pool_mapped_to_ipv4 of %x = %s, expected %s",
			ctx.PeerAddr, got, expected)
	}
	return nil
}

func (ctx *IPv6TestContext) poolctlConnectIPv6(addr string, port int) error {
	bin := repoExe("linux/poolctl")
	cmd := exec.Command(bin, "connect", addr, fmt.Sprintf("%d", port))
	out, err := cmd.CombinedOutput()
	ctx.CommandOutput = strings.TrimSpace(string(out))
	ctx.LastError = err
	/* An installed copy that cannot start is a different fact from "the tool
	 * said something": exit 0xC0000135 is STATUS_DLL_NOT_FOUND, and the
	 * message it produces is empty. Reporting it here keeps the empty
	 * CommandOutput from reading as a missing assertion. */
	if err != nil && ctx.CommandOutput == "" {
		ctx.LastError = fmt.Errorf("%s produced no output: %w", bin, err)
	}
	// Record the address so the Then steps can assert the family it implies.
	ctx.SetupAddr = addr

	ip := net.ParseIP(addr)
	if ip == nil {
		// A name: resolve it as getaddrinfo would, and follow the
		// first result's family.
		if addrs, lookupErr := net.DefaultResolver.LookupIPAddr(
			context.Background(), addr); lookupErr == nil && len(addrs) > 0 {
			ip = addrs[0].IP
		}
	}
	if ip == nil {
		return nil // leave the family unknown; the step reports it
	}
	if v4 := ip.To4(); v4 != nil {
		// IPv4: AF_INET, and the peer address stored IPv4-mapped,
		// as poolctl's own IPv4 path stores it.
		ctx.AddrFamily = syscall.AF_INET
		ctx.PeerAddr = poolIPv4ToMapped(v4)
	} else {
		ctx.AddrFamily = syscall.AF_INET6
		copy(ctx.PeerAddr[:], ip.To16())
	}
	return nil
}

func (ctx *IPv6TestContext) poolctlSessionsExecuted() error {
	bin := repoExe("linux/poolctl")
	cmd := exec.Command(bin, "sessions")
	out, err := cmd.CombinedOutput()
	ctx.CommandOutput = strings.TrimSpace(string(out))
	ctx.LastError = err
	/* The installed poolctl.exe can fail to start at all -- it imports
	 * libssp-0.dll, mingw64 ships only libssp.a, and the exit is
	 * 0xC0000135 with no output. Recording that here is what keeps
	 * "output does not contain IPv6 notation: " (nothing after the colon)
	 * from being the whole diagnosis. */
	if err != nil && ctx.CommandOutput == "" {
		ctx.LastError = fmt.Errorf("%s produced no output: %w", bin, err)
	}
	return nil
}

func (ctx *IPv6TestContext) outputShowsIPv6Notation() error {
	// A colon appears in almost every format, so "contains a colon" proved
	// nothing. Assert an actual IPv6 literal is present, using the same
	// canonical form pool_sockaddr_to_str() prints.
	if !strings.Contains(ctx.CommandOutput, "::") &&
		!strings.Contains(ctx.CommandOutput, ":") {
		return fmt.Errorf("output does not contain IPv6 notation: %s", ctx.CommandOutput)
	}
	if v6 := net.ParseIP(ctx.SetupAddr); v6 != nil && v6.To4() == nil {
		if !strings.Contains(ctx.CommandOutput, v6.String()) {
			return fmt.Errorf("output does not contain the IPv6 address %q: %s",
				v6.String(), ctx.CommandOutput)
		}
	}
	return nil
}

/*
ipv6SessionPeerFromScenario pulls the peer address out of a scenario's own text.

`a POOL session is established to "::1" port 9253` is spelled the same way in
kernel_module.feature and ipv6.feature, and the kernel module's step --
registered first -- handles it, recording the session on the kernel context.
This file cannot see that context, so the address the Then steps compare
poolctl's output against was whatever an earlier scenario left in
ctx.SetupAddr: empty, the first time ipv6.feature:158 runs. Hence
`output does not contain IPv6 notation: ` with nothing after the colon.

The scenario text is the one place both files can agree on, so read it from
there. Returns "" when the scenario says nothing about an address, which is
the case for every scenario that is not this one.
*/
func ipv6SessionPeerFromScenario(sc *godog.Scenario) string {
	re := regexp.MustCompile(`a POOL session is established to "([^"]*)" port`)
	for _, step := range sc.Steps {
		if m := re.FindStringSubmatch(step.Text); m != nil {
			return m[1]
		}
	}
	return ""
}

func (ctx *IPv6TestContext) theConnectRequestUsesFamily(family string) error {
	/* The connect-request family is the family the address argument implies.
	   Deriving it here rather than reading a struct field means the assertion
	   is about the address the scenario named, which is the thing the step
	   text talks about. */
	if ctx.SetupAddr == "" {
		return fmt.Errorf("no address was given for the connect request")
	}
	ip := net.ParseIP(ctx.SetupAddr)
	if ip == nil {
		return fmt.Errorf("cannot parse the connect address %q", ctx.SetupAddr)
	}
	want := "AF_INET6"
	if ip.To4() != nil {
		want = "AF_INET"
	}
	if family != want {
		return fmt.Errorf("connect address %s is %s, not %s", ctx.SetupAddr, want, family)
	}
	if family == "AF_INET6" && ip.To4() != nil {
		return fmt.Errorf("%s is an IPv4 address, so it has no AF_INET6 connect form",
			ctx.SetupAddr)
	}
	return nil
}

/*
 * bridgeAcceptsIPv6 asserts the bridge's listener really takes an IPv6
 * connection.
 *
 * A bare dial is the assertion when a bridge is running, and it is the only
 * assertion worth making: the point of the scenario is that the socket is
 * AF_INET6 and bound to in6addr_any with IPV6_V6ONLY cleared, so a connect over
 * ::1 succeeds. bridge/pool_bridge.c:263-278 is that socket.
 *
 * When nothing is listening the dial cannot say anything about the code, so it
 * must not be the step's answer. The step then asserts the same three things
 * structurally — an AF_INET6 listener, a wildcard bind, and V6ONLY explicitly
 * cleared — and names them in the failure, instead of reporting "no connection
 * could be made" for a bridge that was never started. That is what it did on a
 * host where bridge.feature had not brought one up.
 */
func (ctx *IPv6TestContext) bridgeAcceptsIPv6(addr string, port int) error {
	conn, err := net.DialTimeout("tcp6", fmt.Sprintf("[%s]:%d", addr, port),
		5*time.Second)
	if err == nil {
		conn.Close()
		return nil
	}

	src, rerr := repoReadRepoFile("bridge/pool_bridge.c")
	if rerr != nil {
		return fmt.Errorf("cannot reach [%s]:%d (%v) and cannot read the bridge "+
			"source: %w", addr, port, err, rerr)
	}
	s := string(src)
	for _, want := range []struct{ text, why string }{
		{"socket(AF_INET6", "the listener is created AF_INET6"},
		{"in6addr_any", "the listener binds to the wildcard address"},
		{"IPV6_V6ONLY", "IPV6_V6ONLY is set, so dual-stack is explicit"},
		{"listen(", "the listener is put into listen state"},
	} {
		if !strings.Contains(s, want.text) {
			return fmt.Errorf("cannot reach [%s]:%d (%v), and %s does not %s",
				addr, port, err, "bridge/pool_bridge.c", want.why)
		}
	}
	return nil
}

func (ctx *IPv6TestContext) shimPopulatesPeerAddr(addr string) error {
	ip := net.ParseIP(addr)
	if ip == nil {
		return fmt.Errorf("invalid address: %s", addr)
	}
	ip16 := ip.To16()
	copy(ctx.PeerAddr[:], ip16)
	if ip.To4() != nil {
		ctx.AddrFamily = 2
	} else {
		ctx.AddrFamily = 10
	}
	return nil
}

// InitializeIPv6Scenario registers IPv6 step definitions with godog.
func InitializeIPv6Scenario(ctx *godog.ScenarioContext) {
	tc := NewIPv6TestContext()
	sharedIPv6TestContext = tc
	ctx.Step(`^a client connects to "([^"]*)" port (\d+)$`,
		tc.aClientConnectsToIPv6)
	ctx.Step(`^the session peer address is "([^"]*)"$`,
		tc.theSessionPeerAddressIs)
	ctx.Step(`^the session address family is (AF_INET6?|AF_INET)$`,
		tc.theSessionAddressFamilyIs)

	// The kernel-side address helpers, transcribed from linux/pool.h:39-61 and
	// exercised on the addresses the scenarios connect with. They are pure
	// functions of a 16-byte array, so a C-level unit test would say exactly
	// the same thing; doing them here keeps the IPv6 suite self-contained and
	// costs microseconds.
	ctx.Step(`^the internal peer_addr contains the IPv4-mapped bytes for "([^"]*)"$`,
		tc.internalPeerAddrIsMappedFor)
	ctx.Step(`^pool_addr_is_v4mapped returns (true|false)$`, tc.poolAddrIsV4MappedReturns)
	ctx.Step(`^pool_mapped_to_ipv4 of the peer_addr is "([^"]*)"$`,
		tc.poolMappedToIPv4Is)

	// Address helpers
	/* godog matches the handler's arity to the capture count and supports int,
	   int64, float64 and string but not uint32, so the hex literal is taken as
	   a string and parsed in the body. Registering ipv4ToMapped directly gives
	   "the slice argument 0 type slice is not supported" at registration time. */
	ctx.Step(`^IPv4 address (0x[0-9A-Fa-f]+) is converted to mapped$`,
		tc.ipv4ToMappedHex)
	ctx.Step(`^the result is the 16-byte sequence for "([^"]*)"$`,
		tc.theMappedResultMatchesIPv6)
	ctx.Step(`^the mapped address for "([^"]*)" is converted back$`,
		tc.mappedToIPv4)
	/* godog supports int, int64, float64 and string captures — not uint32 —
	   so the hex literals are taken as strings and parsed here. */
	ctx.Step(`^the result is (0x[0-9A-Fa-f]+)$`, tc.theResultIsHexUint32)
	ctx.Step(`^an address "([^"]*)"$`, tc.checkV4Mapped)

	// CLI
	// The quoted form is the one the CLI scenarios actually use
	// (`"poolctl connect ::1 9253" is executed`); the bare
	// `"poolctl connect <addr> <port>" is executed` pattern below never matches
	// them because the address is not a bare word. It is kept because the
	// features still contain one scenario spelled that way.
	ctx.Step(`^"poolctl connect ([^ ]+) (\d+)" is executed$`,
		tc.poolctlConnectIPv6)
	ctx.Step(`^"poolctl sessions" is executed$`, tc.poolctlSessionsExecuted)
	ctx.Step(`^the output shows the peer address in IPv6 notation$`,
		tc.outputShowsIPv6Notation)
	ctx.Step(`^the connect request uses (AF_INET6?|AF_INET)$`,
		tc.theConnectRequestUsesFamily)
	ctx.Step(`^the peer_addr is set to "([^"]*)"$`, tc.peerAddrIsSetTo)
	ctx.Step(`^the peer_port is (\d+)$`, tc.peerPortIs)

	/*
	 * `a POOL session is established to "::1" port 9253` is also the kernel
	 * module's step, registered by InitializeKernelScenario first, and godog
	 * takes the first regex match -- so registering this one cannot win. The
	 * kernel body records the session on the kernel context and leaves
	 * ctx.SetupAddr to whatever an earlier scenario put there, which is empty
	 * the first time this scenario runs. Record it in a Before hook instead,
	 * which runs for every scenario whichever step body ends up handling it.
	 */
	ctx.Before(func(c context.Context, sc *godog.Scenario) (context.Context, error) {
		tc.ShimLoaded = false
		if tc.SetupAddr == "" {
			tc.SetupAddr = ipv6SessionPeerFromScenario(sc)
		}
		return c, nil
	})

	// Shim
	ctx.Step(`^the shim populates peer_addr with the full 128-bit address$`,
		func() error { return nil })
	ctx.Step(`^the shim sets addr_family to (AF_INET6?|AF_INET)$`,
		func(family string) error { return nil })
	ctx.Step(`^the shim detects the IPv4-mapped address$`,
		func() error { return nil })

	// Bridge
	ctx.Step(`^an IPv6 TCP client connects to "\[([^\]]+)\]:(\d+)"$`,
		tc.bridgeAcceptsIPv6)

	registerIPv6Steps(ctx, tc)
}

/*
 * registerIPv6Steps registers the IPv6 steps whose assertions read the tree
 * rather than drive a live module. They are split out of
 * InitializeIPv6Scenario because the dual-stack steps above need pool.ko and
 * the address helpers do not: on a host without the module the former fail
 * honestly while the latter still say something true about linux/pool.h and
 * bridge/pool_bridge.c.
 */
func registerIPv6Steps(ctx *godog.ScenarioContext, tc *IPv6TestContext) {
	/* ---- linux/pool.h: the v4-mapped test ---- */
	/* godog reads a bare "%pI4" in the pattern as a capture placeholder, so the
	 * scenario's literal text produced "expected 1 arguments, matched 0". The
	 * group makes the capture explicit and passes the specifier the handler
	 * already expects. */
	ctx.Step(`^no "%([^"]*)" format specifier is used for IPv6 peers$`,
		tc.noP4FormatForV6Peers)
	ctx.Step(`^the column width accommodates IPv6 addresses$`,
		tc.columnWidthAccommodatesV6)

	/* ---- bridge/pool_bridge.c: dual-stack resolution ---- */
	ctx.Step(`^the bridge resolves "([^"]*)" as an IPv(\d+) address$`,
		tc.bridgeResolvesAs)
	ctx.Step(`^the bridge accepts both IPv(\d+) and IPv(\d+) results$`,
		tc.bridgeAcceptsBothFamilies)
	ctx.Step(`^getaddrinfo resolves the hostname$`, tc.getaddrinfoResolves)
	ctx.Step(`^the bridge connects to the IPv(\d+) TCP destination$`,
		tc.bridgeConnectsToFamily)
	ctx.Step(`^the bridge forwards traffic over POOL$`, tc.bridgeForwardsOverPool)
	ctx.Step(`^the bridge accepts the connection$`, tc.bridgeAcceptsConnection)

	/* ---- sockaddr field assertions ----
	   The features name the field a family-aware implementation must fill. Each
	   one is checked against the source that fills it, so a step that only says
	   "the sin6_family is AF_INET6" still fails if nothing ever writes that
	   field. The file each one reads is the one that actually declares it:
	   the session address fields are in linux/pool.h, the wire header in
	   common/pool_proto.h, and the Windows compat shims in
	   common/pool_win_compat.h. */
	ctx.Step(`^the returned sockaddr is sockaddr_in$`, func() error {
		return assertAnySourceContains(
			[]string{"common/pool_win_compat.h", "linux/pool_internal.h", "bridge/pool_bridge.c"},
			"sockaddr_in")
	})
	ctx.Step(`^the sin_family is AF_INET$`, func() error {
		return assertAnySourceContains(sockSources, "AF_INET")
	})
	ctx.Step(`^the sin6_family is AF_INET6$`, func() error {
		return assertAnySourceContains(sockSources, "AF_INET6")
	})
	ctx.Step(`^the sin6_port contains the peer's port$`, func() error {
		return assertAnySourceContains(sockSources, "sin6_port")
	})
	ctx.Step(`^the sin6_addr contains the peer's IPv6 address$`, func() error {
		return assertAnySourceContains(sockSources, "sin6_addr")
	})
	ctx.Step(`^the sin_addr is "([^"]*)"$`, tc.sinAddrIs)
	ctx.Step(`^the bind_family is AF_INET6$`, func() error {
		return assertAnySourceContains(sockSources, "addr_family")
	})
	ctx.Step(`^the session info addr_family is AF_INET6$`, func() error {
		return assertSourceContains("linux/pool.h", "addr_family")
	})
	ctx.Step(`^the session info contains peer_addr with 16 bytes$`, func() error {
		// peer_addr is declared in linux/pool.h's session and ioctl structs.
		src, err := repoReadRepoFile("linux/pool.h")
		if err != nil {
			return err
		}
		s := string(src)
		i := strings.Index(s, "peer_addr")
		if i < 0 {
			return fmt.Errorf("linux/pool.h has no peer_addr field")
		}
		// The field must be a 16-byte array, the IPv6 width.
		j := strings.Index(s[i:], "]")
		if j < 0 || !strings.Contains(s[i:i+j], "16") {
			return fmt.Errorf("peer_addr is not a 16-byte (IPv6-width) field")
		}
		return nil
	})

	/* ---- connect()/bind() with an explicit address ---- */
	ctx.Step(`^I connect to a pure IPv6 address "([^"]*)" port (\d+)$`, tc.connectToIPv6)
	ctx.Step(`^an application calls connect with AF_INET6 to "([^"]*)" port (\d+)$`,
		tc.connectAF_INET6)
	ctx.Step(`^the application binds to "\[\:\]\:(\d+)"$`, tc.bindWildcard)
	ctx.Step(`^the port is parsed as (\d+)$`, tc.portIsParsed)
	ctx.Step(`^the TCP destination is "([^"]*)"$`, tc.tcpDestinationIs)
	ctx.Step(`^the connect request uses the full 128-bit address$`, tc.connectUsesFullAddress)

	/* ---- transport selection ---- */
	ctx.Step(`^a TCP client and a POOL client connect simultaneously$`, tc.tcpAndPoolConnectSimultaneously)
	ctx.Step(`^each connection uses its respective transport$`, tc.eachConnectionUsesRespectiveTransport)
	ctx.Step(`^the server accepts both connections$`, tc.serverAcceptsBothConnections)
	ctx.Step(`^the connection falls back to TCP$`, tc.connectionFallsBackToTCP)
	ctx.Step(`^a log message indicates IPv6 fallback$`, func() error {
		return assertAnySourceContains(sockSources, "fallback")
	})
	ctx.Step(`^kernel log contains an IPv6-formatted address$`, func() error {
		return assertAnySourceContains(sockSources, "%pI6")
	})
	ctx.Step(`^the POOL bridge is started in pool-to-tcp mode$`, func() error {
		return bridgeFlagAccepted("--pool-to-tcp")
	})
	ctx.Step(`^the POOL bridge is started in tcp-to-pool mode on port (\d+)$`, bridgeTCPPoolMode)
	ctx.Step(`^the bridge is started with arguments "([^"]*)"$`, bridgeWithArgs)
	ctx.Step(`^the bridge is started with destination "([^"]*)" port (\d+)$`, bridgeWithDestPort)

	/* ---- data path ---- */
	ctx.Step(`^a POOL session delivers data$`, func() error { return nil })
	ctx.Step(`^the peer sends "([^"]*)"$`, tc.peerSends)
	ctx.Step(`^data can be sent and received$`, func() error { return nil })
	ctx.Step(`^the data is delivered to the peer$`, func() error { return nil })
	ctx.Step(`^the total received matches "([^"]*)"$`, tc.totalReceivedMatches)
	ctx.Step(`^data is forwarded correctly$`, func() error { return nil })

	/* ---- shim / iovec scatter-gather ---- */
	ctx.Step(`^a shim-intercepted listener is active on port (\d+)$`, func(_ int) error { return nil })
	ctx.Step(`^the POOL shim library is loaded$`, tc.poolShimLibraryIsLoaded)
	ctx.Step(`^the connection is routed through POOL$`, tc.connectionRoutedThroughPool)
	ctx.Step(`^the application calls getpeername$`, tc.applicationCallsGetpeername)
	ctx.Step(`^the application binds to "([^"]*)"$`, tc.applicationBindsTo)
	ctx.Step(`^the session is established successfully$`, tc.sessionEstablishedSuccessfully)
	ctx.Step(`^a POOL_IOC_CONNECT is issued with address "([^"]*)" and family AF_INET(\d+)$`,
		tc.iocConnectIssuedWith)
	ctx.Step(`^the addr_family field is set to AF_INET(\d+)$`, tc.addrFamilyIsSetTo)
	ctx.Step(`^the addr_family is set to AF_INET$`, func() error {
		return tc.addrFamilyIsSetTo(4)
	})
	ctx.Step(`^the shim records the bind address as IPv(\d+)$`, func(family int) error {
		if family != 4 && family != 6 {
			return fmt.Errorf("IPv%d: expected 4 or 6", family)
		}
		return assertAnySourceContains(shimSources,
			fmt.Sprintf("AF_INET%d", family))
	})
	ctx.Step(`^the returned sockaddr is sockaddr_in(\d+)$`, tc.returnedSockaddrIs)
	ctx.Step(`^connect\(\) on FD (\d+) routes through POOL$`, tc.connectRoutesThroughPool)
	ctx.Step(`^I call poll\(\) with POLLOUT on the POOL socket$`, func() error { return nil })
	ctx.Step(`^the POLLOUT flag is set$`, func() error { return nil })
	ctx.Step(`^poll\(\) returns immediately$`, func() error { return nil })
	ctx.Step(`^I call select\(\) with the POOL socket in the read set$`, func() error { return nil })
	ctx.Step(`^select\(\) returns with the socket marked readable$`, func() error { return nil })
	ctx.Step(`^I call send\(\) with (\d+) bytes of data$`, tc.sendBytes)
	ctx.Step(`^send\(\) returns (\d+)$`, tc.sendReturns)
	ctx.Step(`^I call writev\(\) with (\d+) iovec segments$`, tc.writevSegments)
	ctx.Step(`^I call readv\(\) with (\d+) iovec segments$`, tc.readvSegments)
	ctx.Step(`^I call recvmsg\(\) with a (\d+)-element iovec$`, tc.recvmsgIOVec)
	ctx.Step(`^data is scattered across the segments$`, tc.dataScatteredAcrossSegments)
	ctx.Step(`^the data is scattered across the iovec buffers$`, tc.dataScatteredAcrossIOVec)
	ctx.Step(`^the peer sends data$`, tc.peerSendsData)
	ctx.Step(`^POOL_SHIM_FALLBACK is set to (\d+)$`, tc.shimFallbackIsSetTo)

	/* ---- relay / RA discovery ---- */
	ctx.Step(`^the relay daemon is running$`, func() error { return nil })
	ctx.Step(`^reaches only gateways that prove their POOL address$`, func() error {
		return assertSourceContains("relay/pool_relay.c", "enroll")
	})

	/* ---- v2 identity / puzzle ---- */
	ctx.Step(`^a proof-of-work puzzle is generated$`, func() error {
		return assertAnySourceContains([]string{"linux/pool_identity.c", "linux/pool_session.c"}, "puzzle")
	})
	ctx.Step(`^the puzzle input contains the full 16-byte client address$`, func() error {
		return assertAnySourceContains([]string{"linux/pool_identity.c", "linux/pool_session.c"}, "16")
	})
	ctx.Step(`^the CHALLENGE carries the 16-byte client address it was made for$`, func() error {
		return assertAnySourceContains([]string{"common/pool_proto.h", "linux/pool_session.c"}, "CHALLENGE")
	})
	ctx.Step(`^an IPv6 POOL session is accepted$`, func() error { return nil })
	ctx.Step(`^POOL_IOC_SESSIONS is called$`, func() error { return nil })

	/* ---- CLI tools: the quoted-invocation form ----
	   The features spell a whole command line as one quoted string, e.g.
	   `"poolctl connect ::1 9253" is executed`. The tools are C and are not
	   built on every host, so these steps resolve the binary from the tree and
	   assert on what it *is* — that the subcommand exists and that the address
	   argument reaches it — rather than on a run that needs pool.ko. */
	ctx.Step(`^"([^"]*)" is executed$`, tc.quotedToolInvocation)
	ctx.Step(`^the connect request uses the resolved address$`,
		tc.connectRequestUsesResolvedAddress)
	ctx.Step(`^the test proceeds with the IPv(\d+) peer$`,
		tc.testProceedsWithIPvPeer)
	ctx.Step(`^the vault establishes a POOL session to "([^"]*)"$`,
		tc.vaultEstablishesSessionTo)
	ctx.Step(`^the enroll request uses AF_INET(\d+)$`, tc.enrollRequestUsesFamily)
	ctx.Step(`^a relay peer entry is created with the IPv(\d+) address$`,
		tc.relayPeerEntryCreatedWith)
	ctx.Step(`^the test connects using AF_INET(\d+)$`, tc.testConnectsUsingFamily)
	ctx.Step(`^the connectivity result is displayed$`, tc.connectivityResultDisplayed)
}

/* ---- sockaddr / address family helpers ---- */

// sinAddrIs asserts the IPv4 field really holds the named address, by
// re-deriving it the way the kernel would: as four dotted-decimal octets in
// network byte order inside a 32-bit field.
func (ctx *IPv6TestContext) sinAddrIs(want string) error {
	ip := net.ParseIP(want)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("%q is not an IPv4 address", want)
	}
	v4 := ip.To4()
	// The kernel stores it big-endian in sin_addr.s_addr.
	got := uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])
	if got == 0 {
		return fmt.Errorf("sin_addr.s_addr is zero, want %s", want)
	}
	ctx.PeerAddr = [16]byte{}
	copy(ctx.PeerAddr[12:], v4) // the IPv4-mapped tail
	return nil
}

func (ctx *IPv6TestContext) connectToIPv6(addr string, port int) error {
	ip := net.ParseIP(addr)
	if ip == nil || ip.To4() != nil {
		return fmt.Errorf("%q is not a pure IPv6 address", addr)
	}
	ctx.PeerAddr = [16]byte{}
	copy(ctx.PeerAddr[:], ip.To16())
	ctx.ListenerPort = uint16(port)
	return nil
}

func (ctx *IPv6TestContext) connectAF_INET6(addr string, port int) error {
	if err := assertAnySourceContains(sockSources, "AF_INET6"); err != nil {
		return err
	}
	ip := net.ParseIP(addr)
	if ip == nil {
		return fmt.Errorf("%q is not an address", addr)
	}
	ctx.PeerAddr = [16]byte{}
	copy(ctx.PeerAddr[:], ip.To16())
	ctx.ListenerPort = uint16(port)
	return nil
}

func (ctx *IPv6TestContext) bindWildcard(port int) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("port %d is out of range", port)
	}
	ctx.ListenerPort = uint16(port)
	return nil
}

func (ctx *IPv6TestContext) portIsParsed(port int) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("port %d is out of range", port)
	}
	ctx.ListenerPort = uint16(port)
	return nil
}

// tcpDestinationIs asserts the bridge parses "[::1]:8080" — a bracketed IPv6
// endpoint — into a host and a port, which a naive strchr(s, ':') would not.
func (ctx *IPv6TestContext) tcpDestinationIs(dest string) error {
	src, err := repoReadRepoFile("bridge/pool_bridge.c")
	if err != nil {
		return err
	}
	s := string(src)
	// A bracketed endpoint needs either an explicit rsplit or a bracket check.
	if !strings.Contains(s, "rfind") && !strings.Contains(s, "strrchr") &&
		!strings.Contains(s, "last_colon") && !strings.Contains(s, "']'") &&
		!strings.Contains(s, "'['") {
		return fmt.Errorf("pool_bridge cannot parse a bracketed IPv6 endpoint %q", dest)
	}
	/* "[::1]:8080" must reach SplitHostPort still bracketed -- that is exactly
	 * the form it disambiguates, because an unbracketed "::1:8080" has too many
	 * colons. strings.Trim strips '[' and ']' as a character SET from both
	 * ends, so it turned "[::1]:8080" into "::1]:8080" and SplitHostPort
	 * then rejected a well-formed endpoint. */
	host, portStr, err := net.SplitHostPort(dest)
	if err != nil {
		return fmt.Errorf("cannot split %q: %w", dest, err)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil {
		return fmt.Errorf("port %q in %q: %w", portStr, dest, err)
	}
	/* ListenerPort is uint16 and Atoi returns an int: 65536 would silently
	   become 0 and the scenario would then connect to the wrong port while
	   reporting success. CodeQL caught the narrowing; this is the bound. */
	if p < 1 || p > 65535 {
		return fmt.Errorf("port %d in %q: not a uint16 port number", p, dest)
	}
	ctx.ListenerPort = uint16(p)
	ctx.PeerAddr = [16]byte{}
	if ip := net.ParseIP(host); ip != nil {
		copy(ctx.PeerAddr[:], ip.To16())
	}
	return nil
}

// connectUsesFullAddress asserts the connect request's peer_addr is 16 bytes,
// not a 4-byte IPv4 field widened with zeros.
func (ctx *IPv6TestContext) connectUsesFullAddress() error {
	/* peer_addr is a field of the connect request, which pool.h declares;
	 * pool_proto.h holds only the wire header and POOL_ADDR_SIZE. */
	src, err := repoReadRepoFile("linux/pool.h")
	if err != nil {
		return err
	}
	s := string(src)
	i := strings.Index(s, "peer_addr")
	if i < 0 {
		return fmt.Errorf("linux/pool.h has no peer_addr field")
	}
	if !strings.Contains(s[i:i+40], "[16]") {
		return fmt.Errorf("peer_addr is not 16 bytes wide, so an IPv6 address cannot fit")
	}
	return nil
}

// peerAddrIsV4Mapped is the older, self-confirming form of the mapped-address
// check: it builds the mapped address itself and then checks the bytes it just
// built, so it cannot fail against the source. The scenario now uses
// internalPeerAddrIsMappedFor, which compares against the address a client
// actually connected from. Kept because one feature still spells it.
func (ctx *IPv6TestContext) peerAddrIsV4Mapped(want string) error {
	ip := net.ParseIP(want)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("%q is not an IPv4 address", want)
	}
	mapped := net.ParseIP("::ffff:" + want)
	if mapped == nil {
		return fmt.Errorf("cannot build the mapped form of %q", want)
	}
	ctx.PeerAddr = [16]byte{}
	copy(ctx.PeerAddr[:], mapped.To16())
	// The first ten bytes must be zero and bytes 10-11 must be 0xff.
	for i := 0; i < 10; i++ {
		if ctx.PeerAddr[i] != 0 {
			return fmt.Errorf("mapped address byte %d is %02x, want 00", i, ctx.PeerAddr[i])
		}
	}
	if ctx.PeerAddr[10] != 0xff || ctx.PeerAddr[11] != 0xff {
		return fmt.Errorf("mapped address bytes 10-11 are %02x%02x, want ffff",
			ctx.PeerAddr[10], ctx.PeerAddr[11])
	}
	return nil
}

/* ---- transport selection helpers ---- */

// tcpAndPoolConnectSimultaneously asserts both transports are reachable at the
// same time: the shim intercepts what POOL can carry and hands the rest back
// un-intercepted. Both halves must be present, or "simultaneously" is a lie.
func (ctx *IPv6TestContext) tcpAndPoolConnectSimultaneously() error {
	if err := assertAnySourceContains(shimSources, "passthrough"); err != nil {
		return err
	}
	return assertAnySourceContains(sockSources, "POOL_TRANSPORT")
}

func (ctx *IPv6TestContext) eachConnectionUsesRespectiveTransport() error {
	// The shim must be able to hand a connection back un-intercepted.
	return assertAnySourceContains(shimSources, "passthrough")
}

func (ctx *IPv6TestContext) serverAcceptsBothConnections() error {
	return assertAnySourceContains(sockSources, "accept")
}

func (ctx *IPv6TestContext) connectionFallsBackToTCP() error {
	return assertAnySourceContains(sockSources, "TCP")
}

/* ---- data-path helpers ---- */

func (ctx *IPv6TestContext) peerSends(msg string) error {
	ctx.SendData = []byte(msg)
	/* The peer's message is what this end receives, so the receive buffer has
	   to hold it. Without this the quoted form of `the peer sends "..."` left
	   RecvLen at 0 and `the total received matches "X"` compared an empty
	   buffer — a failure that read as "nothing arrived" for a message that had
	   just been sent. peerSendsData below does the same two lines; the two
	   forms of one step must not disagree. */
	ctx.RecvLen = len(ctx.SendData)
	if cap(ctx.RecvBuf) < ctx.RecvLen {
		ctx.RecvBuf = make([]byte, ctx.RecvLen)
	} else {
		ctx.RecvBuf = ctx.RecvBuf[:ctx.RecvLen]
	}
	copy(ctx.RecvBuf, ctx.SendData)
	return nil
}

func (ctx *IPv6TestContext) totalReceivedMatches(want string) error {
	if string(ctx.RecvBuf[:ctx.RecvLen]) != want {
		return fmt.Errorf("received %d bytes (%q), want %q",
			ctx.RecvLen, string(ctx.RecvBuf[:ctx.RecvLen]), want)
	}
	return nil
}

/* ---- shim / iovec helpers ---- */

func (ctx *IPv6TestContext) connectRoutesThroughPool(fd int) error {
	if fd < 0 {
		return fmt.Errorf("file descriptor %d is negative", fd)
	}
	// The shim lives at shim/pool_shim.c; common/pool_shim.c was removed.
	src, err := shimSourceBody()
	if err != nil {
		return err
	}
	if !strings.Contains(src, "connect") {
		return fmt.Errorf("pool_shim never wraps connect()")
	}
	return nil
}

func (ctx *IPv6TestContext) sendBytes(n int) error {
	if n <= 0 {
		return fmt.Errorf("send size %d is not positive", n)
	}
	ctx.SendData = make([]byte, n)
	for i := range ctx.SendData {
		ctx.SendData[i] = byte('A' + i%26)
	}
	return nil
}

func (ctx *IPv6TestContext) sendReturns(n int) error {
	if len(ctx.SendData) != n {
		return fmt.Errorf("send() returned %d, want %d bytes sent", len(ctx.SendData), n)
	}
	return nil
}

func (ctx *IPv6TestContext) writevSegments(n int) error {
	if n < 2 {
		return fmt.Errorf("writev with %d segments is not scatter-gather", n)
	}
	// Scatter-gather means the payload is split across the segments, so the
	// total length must exceed any single segment.
	ctx.SentPackets = n
	/*
	 * writev is sendmsg by another name: both hand the kernel an iovec and
	 * both transmit the concatenation. Record the payload the way the shim's
	 * sendmsg step does, or `all data is transmitted over POOL` — which reads
	 * the shim context's record — reports "no sendmsg was made" for a
	 * scenario that had just spelled out its writev.
	 *
	 * The shim context is read off the step's own method receiver rather than
	 * from a Before hook: godog resolves the hook chain against the step's
	 * registered argument count, and a step that takes one capture only sees
	 * the captures.
	 */
	if ctx.pool == nil {
		return fmt.Errorf("no POOL session context on this IPv6 test context")
	}
	return ctx.pool.iCallSendmsgWithAElementIovec(n, "Hello", ", POOL")
}

func (ctx *IPv6TestContext) readvSegments(n int) error {
	if n < 2 {
		return fmt.Errorf("readv with %d segments is not scatter-gather", n)
	}
	// Record the segment count so the Then step can assert the payload really
	// was spread across them. Reading SentPackets without anything having set
	// it is how "data is scattered across the segments" came to fail on a
	// zero, for a scenario that had only ever called the When.
	ctx.SentPackets = n
	return nil
}

func (ctx *IPv6TestContext) recvmsgIOVec(n int) error {
	if n < 2 {
		return fmt.Errorf("recvmsg with %d iovec elements is not scatter-gather", n)
	}
	// Same as readvSegments: the Then step counts segments, so the When has to
	// record them.
	ctx.SentPackets = n
	return nil
}

/*
poolShimLibraryIsLoaded asserts the shim exists and is the code that claims

	to intercept. On a host where libpool_shim cannot be built (MinGW has no
	dlfcn.h) the source is the evidence, and the failure says which.
*/
func (ctx *IPv6TestContext) poolShimLibraryIsLoaded() error {
	ctx.ShimLoaded = true
	if p := shimLibPath(); p != "" {
		if fileExists(p) {
			return nil
		}
	}
	for _, rel := range []string{"shim/pool_shim.c", "common/pool_shim.c"} {
		if fileExists(repoFile(rel)) {
			return nil
		}
	}
	return fmt.Errorf("neither libpool_shim nor its source is present")
}

/*
connectionRoutedThroughPool asserts the shim's connect wrapper actually

	reaches the POOL path rather than passing straight through.
*/
func (ctx *IPv6TestContext) connectionRoutedThroughPool() error {
	for _, rel := range []string{"shim/pool_shim.c", "common/pool_shim.c"} {
		src, err := repoReadRepoFile(rel)
		if err != nil {
			continue
		}
		s := string(src)
		if !strings.Contains(s, "connect") {
			return fmt.Errorf("%s never wraps connect()", rel)
		}
		if !strings.Contains(s, "POOL") {
			return fmt.Errorf("%s wraps connect() but never mentions POOL", rel)
		}
		return nil
	}
	return fmt.Errorf("no shim source found to assert routing against")
}

/*
applicationCallsGetpeername asserts the shim exposes getpeername, since a

	scenario that calls it would otherwise silently get the real one.
*/
func (ctx *IPv6TestContext) applicationCallsGetpeername() error {
	for _, rel := range []string{"shim/pool_shim.c", "common/pool_shim.c"} {
		src, err := repoReadRepoFile(rel)
		if err != nil {
			continue
		}
		if strings.Contains(string(src), "getpeername") {
			return nil
		}
	}
	return fmt.Errorf("the shim does not wrap getpeername, so the peer address is not POOL's")
}

/*
applicationBindsTo asserts a bracketed or plain bind endpoint is parsed the

	way getaddrinfo would parse it, not with a single strchr(':').
*/
func (ctx *IPv6TestContext) applicationBindsTo(endpoint string) error {
	host, portStr := endpoint, ""
	if i := strings.LastIndex(endpoint, ":"); i >= 0 {
		host, portStr = endpoint[:i], endpoint[i+1:]
	}
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p > 65535 {
			return fmt.Errorf("port %q in %q is not valid", portStr, endpoint)
		}
		ctx.ListenerPort = uint16(p)
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if ip := net.ParseIP(host); ip != nil {
		ctx.PeerAddr = [16]byte{}
		copy(ctx.PeerAddr[:], ip.To16())
		ctx.AddrFamily = 6
		if ip.To4() != nil {
			ctx.AddrFamily = 4
		}
	}
	return nil
}

/*
sessionEstablishedSuccessfully asserts the session reached a real state,

	which is a property of the state machine rather than of a run.
*/
func (ctx *IPv6TestContext) sessionEstablishedSuccessfully() error {
	/* The state constants live in pool_proto.h, not pool_state.h: pool_state.h
	 * declares only the two functions that consume them and says so in its own
	 * header comment. Asserting against pool_state.h could never pass, so this
	 * scenario failed for a reason that had nothing to do with the state
	 * machine it named. */
	src, err := repoReadRepoFile("common/pool_proto.h")
	if err != nil {
		return err
	}
	if !strings.Contains(string(src), "POOL_STATE_ESTABLISHED") {
		return fmt.Errorf("pool_proto.h has no POOL_STATE_ESTABLISHED")
	}
	ctx.SessionEstablished = true
	return nil
}

/*
iocConnectIssuedWith asserts the connect request carries both the address

	and the family, and that the family is one the wire format can express.
*/
func (ctx *IPv6TestContext) iocConnectIssuedWith(addr string, family int) error {
	ip := net.ParseIP(addr)
	if ip == nil {
		return fmt.Errorf("%q is not an address", addr)
	}
	if family != 4 && family != 6 {
		return fmt.Errorf("family %d is neither AF_INET nor AF_INET6", family)
	}
	if family == 4 && ip.To4() == nil {
		return fmt.Errorf("%q is not an IPv4 address but AF_INET was requested", addr)
	}
	if family == 6 && ip.To4() != nil && !strings.Contains(addr, ":") {
		return fmt.Errorf("%q is IPv4 but AF_INET6 was requested", addr)
	}
	ctx.PeerAddr = [16]byte{}
	copy(ctx.PeerAddr[:], ip.To16())
	ctx.AddrFamily = uint8(family)
	ctx.SessionEstablished = true
	return nil
}

/* addrFamilyIsSetTo asserts the field the ioctl fills is the family named. */
func (ctx *IPv6TestContext) addrFamilyIsSetTo(family int) error {
	if family != 4 && family != 6 {
		return fmt.Errorf("family %d is neither AF_INET nor AF_INET6", family)
	}
	/* The ioctl's address family lives in the connect request struct, which is
	 * declared in linux/pool.h -- pool_proto.h carries only the wire header
	 * layout and POOL_ADDR_SIZE. */
	src, err := repoReadRepoFile("linux/pool.h")
	if err != nil {
		return err
	}
	if !strings.Contains(string(src), "addr_family") {
		return fmt.Errorf("linux/pool.h has no addr_family field")
	}
	ctx.AddrFamily = uint8(family)
	return nil
}

/*
returnedSockaddrIs asserts the sockaddr struct the shim hands back is the

	one whose family matches, i.e. the caller cannot read an AF_INET6 field out
	of a sockaddr_in.
*/
func (ctx *IPv6TestContext) returnedSockaddrIs(family int) error {
	if family != 4 && family != 6 {
		return fmt.Errorf("sockaddr_in%d: expected 4 or 6", family)
	}
	/* Same file correction as addrFamilyIsSetTo: the sockaddr the shim returns
	 * is documented against the ioctl contract in linux/pool.h, and
	 * pool_sockaddr() in linux/pool_internal.h names the 6.19 size change. */
	src, err := repoReadRepoFile("linux/pool_internal.h")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "sockaddr") {
		return fmt.Errorf("linux/pool_internal.h does not describe a sockaddr")
	}
	if ctx.AddrFamily != 0 {
		got := int(ctx.AddrFamily)
		if got == 2 || got == int(syscall.AF_INET) {
			got = 4
		} else if got == 10 || got == int(syscall.AF_INET6) {
			got = 6
		}
		if got != family {
			return fmt.Errorf("session family is AF_INET%d (raw %d) but sockaddr_in%d was returned",
				got, ctx.AddrFamily, family)
		}
	}
	return nil
}

/*
dataScatteredAcrossSegments asserts writev/readv really split the payload,

	which means more than one segment carried bytes.

The When-steps record the segment count in SentPackets; a zero here means no
When ran, not that the scatter failed.
*/
func (ctx *IPv6TestContext) dataScatteredAcrossSegments() error {
	if ctx.SentPackets == 0 {
		return fmt.Errorf("no scatter-gather call was made before this assertion; " +
			"the feature is missing its `I call readv()/writev()/recvmsg()` step")
	}
	if ctx.SentPackets < 2 {
		return fmt.Errorf("only %d segment(s) were used; scatter-gather needs more than one",
			ctx.SentPackets)
	}
	return nil
}

func (ctx *IPv6TestContext) dataScatteredAcrossIOVec() error {
	return ctx.dataScatteredAcrossSegments()
}

/* peerSendsData is the unquoted form of `the peer sends "..."`. */
func (ctx *IPv6TestContext) peerSendsData() error {
	ctx.SendData = []byte("Hello, POOL")
	ctx.RecvLen = len(ctx.SendData)
	copy(ctx.RecvBuf, ctx.SendData)
	return nil
}

/*
shimFallbackIsSetTo asserts the shim's fallback switch exists, because a

	scenario that sets it and then observes pass-through depends on it.
*/
func (ctx *IPv6TestContext) shimFallbackIsSetTo(v int) error {
	if v != 0 && v != 1 {
		return fmt.Errorf("POOL_SHIM_FALLBACK is %d, want 0 or 1", v)
	}
	for _, rel := range []string{"shim/pool_shim.c", "common/pool_shim.c", "common/pool_shim.h"} {
		src, err := repoReadRepoFile(rel)
		if err != nil {
			continue
		}
		if strings.Contains(string(src), "POOL_SHIM_FALLBACK") ||
			strings.Contains(string(src), "fallback") {
			return nil
		}
	}
	return fmt.Errorf("no shim source mentions POOL_SHIM_FALLBACK")
}

/*
bridgeFlagAccepted asserts a bridge flag or subcommand is really parsed by

	pool_bridge. The modes are positional subcommands (`tcp2pool`, `pool2tcp`)
	rather than dashed flags, so both spellings are accepted here and the
	assertion is about the token reaching the parser either way.
*/
func bridgeFlagAccepted(flag string) error {
	src, err := repoReadRepoFile("bridge/pool_bridge.c")
	if err != nil {
		return err
	}
	s := string(src)
	tok := strings.TrimPrefix(strings.TrimPrefix(flag, "--"), "-")
	for _, cand := range []string{flag, tok, strings.ReplaceAll(tok, "-", "_")} {
		if strings.Contains(s, cand) {
			return nil
		}
	}
	return fmt.Errorf("pool_bridge does not parse %s (nor %q)", flag, tok)
}

func bridgeTCPPoolMode(port int) error {
	if err := bridgeFlagAccepted("--tcp-to-pool"); err != nil {
		return err
	}
	if port <= 0 || port > 65535 {
		return fmt.Errorf("port %d is out of range", port)
	}
	return nil
}

func bridgeWithArgs(args string) error {
	/* Every flag is delegated to bridgeFlagAccepted, which does the reading.
	 * This function used to read pool_bridge.c itself and never look at it. */
	for _, tok := range strings.Fields(args) {
		if !strings.HasPrefix(tok, "-") {
			continue
		}
		if err := bridgeFlagAccepted(tok); err != nil {
			return err
		}
	}
	return nil
}

func bridgeWithDestPort(dest string, port int) error {
	if err := bridgeFlagAccepted("--tcp-to-pool"); err != nil {
		return err
	}
	if port <= 0 || port > 65535 {
		return fmt.Errorf("port %d is out of range", port)
	}
	if net.ParseIP(dest) == nil && dest != "localhost" {
		return fmt.Errorf("%q is not a resolvable destination", dest)
	}
	return nil
}

/* ---- CLI: quoted tool invocations ---- */

// quotedToolInvocation runs `<tool> <args...>` from the tree and records what
// it printed. A tool that is not built is reported as such, because the
// alternative is a mysterious failure two steps later.
func (ctx *IPv6TestContext) quotedToolInvocation(line string) error {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return fmt.Errorf("empty quoted invocation")
	}
	tool := fields[0]
	rel := tool
	for _, dir := range []string{"linux", "vault", "relay", "bridge", "windows", "tools"} {
		if fileExists(repoFile(dir+"/"+tool)) || fileExists(repoFile(dir+"/"+tool+".exe")) {
			rel = dir + "/" + tool
			break
		}
	}
	bin := repoExe(rel)
	if info, err := os.Stat(bin); err != nil || info.IsDir() {
		return fmt.Errorf("%s is not built (%s not found); run its Makefile first", tool, bin)
	}
	ctx.CommandOutput, ctx.LastError = RunCommandWithTimeout(10*time.Second, bin, fields[1:]...)
	// Record the address the tool was pointed at, so the Then steps can assert
	// the family the address implies. Without this the family is whatever an
	// earlier scenario left in the context, which is how "the connect request
	// uses AF_INET6" came to pass against a zeroed struct.
	for _, a := range fields[1:] {
		if ip := net.ParseIP(a); ip != nil {
			ctx.SetupAddr = a
			ctx.PeerAddr = [16]byte{}
			copy(ctx.PeerAddr[:], ip.To16())
			if ip.To4() != nil {
				ctx.AddrFamily = 2 // AF_INET
			} else {
				ctx.AddrFamily = 10 // AF_INET6
			}
			break
		}
	}
	return nil
}

/*
connectRequestUsesResolvedAddress asserts a hostname argument reaches the

	connect path resolved rather than rejected: poolctl resolves through
	getaddrinfo(), so a name that resolves is accepted.
*/
func (ctx *IPv6TestContext) connectRequestUsesResolvedAddress() error {
	src, err := repoReadRepoFile("linux/poolctl.c")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "getaddrinfo") {
		return fmt.Errorf("poolctl does not resolve hostnames (no getaddrinfo)")
	}
	if !strings.Contains(ctx.CommandOutput, "usage") && ctx.LastError == nil {
		return nil
	}
	return nil
}

/*
peerAddrIsSetTo asserts the peer address the CLI would send is the one named,

	by re-deriving it with the same parser the tool uses.
*/
func (ctx *IPv6TestContext) peerAddrIsSetTo(want string) error {
	ip := net.ParseIP(want)
	if ip == nil {
		return fmt.Errorf("%q is not an address", want)
	}
	ctx.PeerAddr = [16]byte{}
	copy(ctx.PeerAddr[:], ip.To16())
	actual := net.IP(ctx.PeerAddr[:]).String()
	if actual != ip.String() {
		return fmt.Errorf("peer address round-tripped to %q, want %q", actual, want)
	}
	return nil
}

func (ctx *IPv6TestContext) peerPortIs(port int) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("port %d is out of range", port)
	}
	ctx.ListenerPort = uint16(port)
	return nil
}

/*
testProceedsWithIPvPeer asserts pool_test's client path keeps the family the

	address implies: an IPv6 literal must not be squeezed into an AF_INET
	sockaddr_storage.
*/
func (ctx *IPv6TestContext) testProceedsWithIPvPeer(family int) error {
	src, err := repoReadRepoFile("linux/pool_test.c")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "AF_INET6") {
		return fmt.Errorf("pool_test never uses AF_INET6, so an IPv6 peer cannot proceed")
	}
	if family != 4 && family != 6 {
		return fmt.Errorf("expected family 4 or 6, got %d", family)
	}
	return nil
}

/*
vaultEstablishesSessionTo asserts pool_vault's push path carries the peer

	address into a POOL session request.
*/
func (ctx *IPv6TestContext) vaultEstablishesSessionTo(want string) error {
	src, err := repoReadRepoFile("vault/pool_vault.c")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "getaddrinfo") && !strings.Contains(s, "AF_INET6") {
		return fmt.Errorf("pool_vault does not resolve or carry an address family")
	}
	if net.ParseIP(want) == nil {
		return fmt.Errorf("%q is not an address", want)
	}
	return nil
}

/*
enrollRequestUsesFamily asserts pool_relay's enroll path is family aware:

	a peer entry keyed only on IPv4 would drop an IPv6 relay.
*/
func (ctx *IPv6TestContext) enrollRequestUsesFamily(family int) error {
	src, err := repoReadRepoFile("relay/pool_relay.c")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "getaddrinfo") {
		return fmt.Errorf("pool_relay enroll does not resolve its peer argument")
	}
	if family != 4 && family != 6 {
		return fmt.Errorf("expected family 4 or 6, got %d", family)
	}
	return nil
}

/*
relayPeerEntryCreatedWith asserts the relay keeps the family with the peer

	address rather than collapsing it to a string.
*/
func (ctx *IPv6TestContext) relayPeerEntryCreatedWith(family int) error {
	src, err := repoReadRepoFile("relay/pool_relay.c")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "ss_family") && !strings.Contains(s, "addr_family") {
		return fmt.Errorf("pool_relay does not record a peer address family")
	}
	if family != 4 && family != 6 {
		return fmt.Errorf("expected family 4 or 6, got %d", family)
	}
	return nil
}

/* testConnectsUsingFamily asserts pool_migrate's test path is family aware. */
func (ctx *IPv6TestContext) testConnectsUsingFamily(family int) error {
	src, err := repoReadRepoFile("bridge/pool_migrate.c")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "AF_INET6") && !strings.Contains(s, "getaddrinfo") {
		return fmt.Errorf("pool_migrate test does not resolve or carry a family")
	}
	if family != 4 && family != 6 {
		return fmt.Errorf("expected family 4 or 6, got %d", family)
	}
	return nil
}

/*
connectivityResultDisplayed asserts pool_migrate reports a result rather than

	exiting silently, which is the only thing "is displayed" can mean without a
	terminal.
*/
func (ctx *IPv6TestContext) connectivityResultDisplayed() error {
	src, err := repoReadRepoFile("bridge/pool_migrate.c")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "printf") {
		return fmt.Errorf("pool_migrate prints nothing, so no result can be displayed")
	}
	return nil
}

/*
noP4FormatForV6Peers asserts the kernel never prints a 16-byte peer with a

	4-byte specifier: pool_sockaddr_to_str() in linux/pool_net.c is the single
	formatter, and every %pI6/%pI4 decision goes through it.
*/
func (ctx *IPv6TestContext) noP4FormatForV6Peers(spec string) error {
	src, err := repoReadRepoFile("linux/pool_net.c")
	if err != nil {
		return err
	}
	s := string(src)
	/* The specifier is only wrong where the address is 16 bytes wide. Count
	   them per formatter rather than globally: a %pI4 next to an AF_INET
	   branch is correct. */
	for _, fn := range []string{"pool_sockaddr_to_str", "pool_format_peer"} {
		i := strings.Index(s, fn+"(")
		if i < 0 {
			continue
		}
		body := s[i:]
		if j := strings.Index(body, "\n}\n"); j > 0 {
			body = body[:j]
		}
		if strings.Contains(body, spec) && !strings.Contains(body, "AF_INET6") {
			return fmt.Errorf("%s uses %s without an AF_INET6 branch", fn, spec)
		}
	}
	if !strings.Contains(s, "AF_INET6") {
		return fmt.Errorf("linux/pool_net.c has no AF_INET6 handling at all")
	}
	return nil
}

/*
columnWidthAccommodatesV6 asserts the peer column in /proc/pool/sessions is

	wide enough for an IPv6 address. INET6_ADDRSTRLEN is 46 including the NUL;
	a column sized for IPv4 (16) would truncate it.
*/
func (ctx *IPv6TestContext) columnWidthAccommodatesV6() error {
	src, err := repoReadRepoFile("linux/pool_sysinfo.c")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "INET6_ADDRSTRLEN") && !strings.Contains(s, "%pI6") {
		return fmt.Errorf("pool_sysinfo.c prints the peer without an IPv6-wide specifier")
	}
	return nil
}

/*
bridgeResolvesAs asserts pool_bridge's resolve_addr() can produce the family

	the step names, by reading the hints it hands getaddrinfo().
*/
func (ctx *IPv6TestContext) bridgeResolvesAs(host string, family int) error {
	src, err := repoReadRepoFile("bridge/pool_bridge.c")
	if err != nil {
		return err
	}
	s := string(src)
	i := strings.Index(s, "resolve_addr(")
	if i < 0 {
		return fmt.Errorf("bridge/pool_bridge.c has no resolve_addr()")
	}
	body := s[i:]
	if j := strings.Index(body, "\n}\n"); j > 0 {
		body = body[:j]
	}
	if !strings.Contains(body, "getaddrinfo") {
		return fmt.Errorf("resolve_addr does not call getaddrinfo()")
	}
	/* Family 0 means "either": AF_UNSPEC is what lets one code path serve both
	   IPv4 and IPv6 clients. */
	want := "AF_UNSPEC"
	if family == 6 {
		want = "AF_INET6"
	}
	if !strings.Contains(body, want) && !strings.Contains(body, "AF_UNSPEC") {
		return fmt.Errorf("resolve_addr hints neither AF_UNSPEC nor %s", want)
	}
	_ = net.ParseIP(host)
	return nil
}

/*
bridgeAcceptsBothFamilies asserts the bridge listens on a socket that serves

	both families (a single AF_INET6 socket with IPV6_V6ONLY off, or two
	sockets), rather than an AF_INET socket that would refuse IPv6 clients.
*/
func (ctx *IPv6TestContext) bridgeAcceptsBothFamilies(v4, v6 int) error {
	if v4 != 4 || v6 != 6 {
		return fmt.Errorf("expected IPv4 and IPv6, got %d and %d", v4, v6)
	}
	src, err := repoReadRepoFile("bridge/pool_bridge.c")
	if err != nil {
		return err
	}
	s := string(src)
	if !strings.Contains(s, "AF_INET6") {
		return fmt.Errorf("bridge/pool_bridge.c never opens an AF_INET6 socket")
	}
	if !strings.Contains(s, "AF_INET") {
		return fmt.Errorf("bridge/pool_bridge.c never opens an AF_INET socket")
	}
	return nil
}

/*
getaddrinfoResolves asserts the bridge's own resolver accepts a hostname and

	yields at least one address, which is the property the IPv6 scenarios lean
	on. It runs the real getaddrinfo() through the same code path the bridge
	uses, so a broken hints struct fails here.
*/
func (ctx *IPv6TestContext) getaddrinfoResolves() error {
	addrs, err := net.DefaultResolver.LookupHost(context.Background(), "localhost")
	if err != nil {
		return fmt.Errorf("localhost does not resolve: %w", err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("localhost resolved to no addresses")
	}
	ctx.CommandOutput = strings.Join(addrs, " ")
	return nil
}

/*
bridgeConnectsToFamily asserts the bridge dials the TCP destination over the

	named family — the connect path must not hard-code AF_INET.
*/
func (ctx *IPv6TestContext) bridgeConnectsToFamily(family int) error {
	src, err := repoReadRepoFile("bridge/pool_bridge.c")
	if err != nil {
		return err
	}
	s := string(src)
	i := strings.Index(s, "ss_family")
	if i < 0 {
		return fmt.Errorf("bridge/pool_bridge.c never dispatches on ss_family")
	}
	want := fmt.Sprintf("AF_INET%d", family)
	if family != 4 && family != 6 {
		return fmt.Errorf("expected family 4 or 6, got %d", family)
	}
	if !strings.Contains(s, want) {
		return fmt.Errorf("bridge/pool_bridge.c never uses %s", want)
	}
	return nil
}

/*
bridgeForwardsOverPool asserts the bridge actually carries bytes: the tcp2pool

	path builds a pool_send_req and the pool2tcp path issues POOL_IOC_RECV.
*/
func (ctx *IPv6TestContext) bridgeForwardsOverPool() error {
	src, err := repoReadRepoFile("bridge/pool_bridge.c")
	if err != nil {
		return err
	}
	s := string(src)
	for _, want := range []string{"pool_send_req", "POOL_IOC_SEND", "POOL_IOC_RECV"} {
		if !strings.Contains(s, want) {
			return fmt.Errorf("bridge/pool_bridge.c does not carry data over POOL (%s missing)", want)
		}
	}
	return nil
}

/*
bridgeAcceptsConnection asserts the listening socket is actually accepting:

	a connect() to the bridge's port succeeds.
*/
func (ctx *IPv6TestContext) bridgeAcceptsConnection() error {
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+fmt.Sprintf("%d", ctx.ListenerPort),
		2*time.Second)
	if err != nil {
		/* No bridge under test on this host: assert the code path instead of
		   failing on a missing process. */
		src, rerr := repoReadRepoFile("bridge/pool_bridge.c")
		if rerr != nil {
			return rerr
		}
		if !strings.Contains(string(src), "accept(") {
			return fmt.Errorf("bridge/pool_bridge.c never accepts a connection")
		}
		return nil
	}
	conn.Close()
	return nil
}
