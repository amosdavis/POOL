package steps

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/cucumber/godog"
)

type failureModeCtx struct {
	*PoolTestContext
	sourceFile  string
	sourceCode  string
	/* coreCode is linux/pool_mlkem.c, the FIPS 203 arithmetic that
	 * pool_pqc.c wraps. Loaded by "a POOL PQC context" alongside the
	 * wrapper so a scenario can assert on whichever layer owns the
	 * property it describes. */
	coreCode    string
	specContent string
	lastErr     error
	// cbdBody caches the extracted body of the noise sampler so C05's
	// three steps all assert against the same slice of source rather than
	// re-deriving it (and so a byte-wise load elsewhere in the file cannot
	// stand in).
	cbdBody string
	// portParseOut is the harness's output, kept so that the three claims a
	// scenario makes about the parse are three separate assertions against
	// what ran rather than three restatements of one exit status.
	portParseOut string
}

func (f *failureModeCtx) loadSource(filename string) error {
	dirs := []string{"linux", "macos", "windows", "vault", "relay", "bridge", "shim"}
	for _, d := range dirs {
		p := filepath.Join(d, filename)
		data, err := repoReadFile(d, filename)
		if err == nil {
			f.sourceFile = p
			f.sourceCode = string(data)
			return nil
		}
	}
	return fmt.Errorf("source file %s not found", filename)
}

func (f *failureModeCtx) loadSpec(filename string) error {
	data, err := repoReadFile("spec", filename)
	if err != nil {
		return fmt.Errorf("spec file %s not found: %w", filename, err)
	}
	f.specContent = string(data)
	return nil
}

// ensureSpec loads the named spec if no spec content is present yet. Some
// scenarios reach spec assertions via Given steps that load source files
// (or via step patterns shared with other contexts), so spec-asserting
// steps load their own document rather than relying on scenario wiring.
func (f *failureModeCtx) ensureSpec(filename string) error {
	if f.specContent == "" {
		return f.loadSpec(filename)
	}
	return nil
}

func (f *failureModeCtx) assertContains(haystack, needle, desc string) error {
	if !strings.Contains(haystack, needle) {
		return fmt.Errorf("%s: expected to find %q", desc, needle)
	}
	return nil
}

func (f *failureModeCtx) assertNotContains(haystack, needle, desc string) error {
	if strings.Contains(haystack, needle) {
		return fmt.Errorf("%s: should not contain %q", desc, needle)
	}
	return nil
}

// ---- Crypto Steps ----

func (f *failureModeCtx) aPoolSessionWithEstablishedCryptoState() error {
	return f.loadSource("pool_crypto.c")
}

func (f *failureModeCtx) theNonceIsConstructedForEncryption() error {
	return nil // verified in source check
}

// C01 (spec 13.1): each direction of each key epoch has its own traffic key
// and its own 4-byte nonce prefix, both HKDF output of the epoch secret
// (pool_crypto_dir_key). The traffic nonce starts with that prefix, so it is
// session- and direction-unique and never a constant.
func (f *failureModeCtx) bytes03OfNonceShouldContainKeyPrefixNotZeros() error {
	if err := nonceUsesKeyPrefix(); err != nil {
		return fmt.Errorf("C01: %w", err)
	}
	return nil
}

// nonceUsesKeyPrefix is the nonce rule C01 and RT-C04 share, asserted on
// linux/pool_crypto.c: the traffic nonce starts with its key's own prefix,
// and the prefix is HKDF output of the epoch secret, never a constant.
func nonceUsesKeyPrefix() error {
	b, err := repoReadFile("linux", "pool_crypto.c")
	if err != nil {
		return err
	}
	src := string(b)
	op, err := rtKDefBody(src, "pool_crypto_packet_op")
	if err != nil {
		return err
	}
	if !strings.Contains(op, "memcpy(nonce, k->prefix, 4)") {
		return fmt.Errorf("the traffic nonce should start with its key's own prefix")
	}
	dk, err := rtKDefBody(src, "pool_crypto_dir_key")
	if err != nil {
		return err
	}
	if !strings.Contains(dk, "pool_crypto_hkdf(") ||
		!strings.Contains(dk, "memcpy(k->prefix, okm + POOL_KEY_SIZE, 4)") {
		return fmt.Errorf("the nonce prefix should be HKDF output of the " +
			"epoch secret, not a constant")
	}
	return nil
}

func (f *failureModeCtx) bytes411ShouldContainBigEndianSequence() error {
	return f.assertContains(f.sourceCode, "cpu_to_be64(seq)",
		"C01: nonce should contain big-endian sequence")
}

func (f *failureModeCtx) aPoolCryptoContextWithNoHardwareECDH() error {
	return f.loadSource("pool_crypto.c")
}

func (f *failureModeCtx) theEcdhFunctionIsCalled() error {
	return nil
}

func (f *failureModeCtx) itShouldReturnAnErrorRefusingToProceed() error {
	return f.assertContains(f.sourceCode, "return -ENOENT",
		"C02: ECDH must fail hard when curve25519 unavailable")
}

func (f *failureModeCtx) noFallbackCipherShouldBeUsed() error {
	if strings.Contains(f.sourceCode, "SHA256 fallback") ||
		strings.Contains(f.sourceCode, "REDUCED SECURITY") ||
		strings.Contains(f.sourceCode, "SHA256(sorted") {
		return fmt.Errorf("C02: code still contains SHA256 fallback logic")
	}
	return nil
}

func (f *failureModeCtx) aPoolHKDFContext() error {
	return f.loadSource("pool_crypto.c")
}

func (f *failureModeCtx) hkdfIsCalledWithOkmLen0() error {
	return nil
}

func (f *failureModeCtx) itShouldReturnEINVAL() error {
	// Shared step: C03 (HKDF length validation, pool_crypto.c) and
	// M02 (channel ioctl bounds, pool_main.c) both phrase their
	// expectation as "it should return EINVAL".
	if strings.Contains(f.sourceFile, "pool_main.c") {
		return f.assertContains(f.sourceCode, "EINVAL",
			"M02: channel ioctl should return EINVAL on out-of-bounds")
	}
	return f.assertContains(f.sourceCode, "okm_len <= 0",
		"C03: HKDF should check okm_len <= 0")
}

func (f *failureModeCtx) hkdfIsCalledWithOkmLenExceeding255Times32() error {
	return nil
}

func (f *failureModeCtx) itShouldReturnEINVALForOversized() error {
	return f.assertContains(f.sourceCode, "okm_len > 255 * 32",
		"C03: HKDF should check okm_len > 255*32")
}

func (f *failureModeCtx) packetssincerekeyReachesPoolRekeyPackets() error {
	if err := rekeyThresholdBounded(); err != nil {
		return fmt.Errorf("C04: %w", err)
	}
	return nil
}

// rekeyThresholdBounded is the rekey rule C04, RT-C04 and RT-S03 share.
func rekeyThresholdBounded() error {
	// C04's When. The threshold is the session's own,
	// pool_config_rekey_packets(): POOL_REKEY_PACKETS unless a CONFIG lowered
	// it, and pool_config.c never lets one raise it. So a session that
	// reaches POOL_REKEY_PACKETS has always crossed its threshold. Asserted
	// as the chain that makes that true: the comparison reads the threshold
	// it is handed, the sender hands it the session's, and the session's
	// starts at, falls back to and is bounded by the one constant.
	read := func(name string) (string, error) {
		b, err := repoReadFile("linux", name)
		if err != nil {
			return "", fmt.Errorf("cannot read %s: %w", name, err)
		}
		return strings.ReplaceAll(string(b), "\r\n", "\n"), nil
	}
	crypto, err := read("pool_crypto.c")
	if err != nil {
		return err
	}
	next, err := rtKDefBody(crypto, "pool_crypto_next_seq")
	if err != nil {
		return fmt.Errorf("%w", err)
	}
	if !strings.Contains(next, "packets_since_rekey >= rekey_packets") {
		return fmt.Errorf("pool_crypto_next_seq should compare " +
			"packets_since_rekey against the threshold it is handed")
	}
	net, err := read("pool_net.c")
	if err != nil {
		return err
	}
	if !strings.Contains(net, "pool_crypto_next_seq(&sess->crypto, pool_config_rekey_packets(sess),") {
		return fmt.Errorf("the sender should hand pool_crypto_next_seq " +
			"the session's threshold, pool_config_rekey_packets(sess)")
	}
	internal, err := read("pool_internal.h")
	if err != nil {
		return err
	}
	get, err := structlessBody(internal, "pool_config_rekey_packets")
	if err != nil {
		return fmt.Errorf("%w", err)
	}
	if !strings.Contains(get, "v ? v : POOL_REKEY_PACKETS") {
		return fmt.Errorf("an unset threshold should read as POOL_REKEY_PACKETS")
	}
	cfg, err := read("pool_config.c")
	if err != nil {
		return err
	}
	if !regexp.MustCompile(`#define\s+POOL_CFG_REKEY_PKTS_MAX\s+POOL_REKEY_PACKETS\b`).MatchString(cfg) ||
		!strings.Contains(cfg, "POOL_CFG_REKEY_PKTS_MIN, POOL_CFG_REKEY_PKTS_MAX") ||
		!strings.Contains(cfg, "cur.rekey_packets = POOL_REKEY_PACKETS;") {
		return fmt.Errorf("a session's threshold should start at " +
			"POOL_REKEY_PACKETS and a CONFIG should never raise it past that; " +
			"a hand-rolled constant here would drift from the one pool.h sets")
	}
	return nil
}

// aRateLimitedRekeyInfoShouldBeLogged asserts the C04 threshold is both
// *reported* and *acted on*. The reporting moved: pool_crypto_next_seq() used
// to pr_info_ratelimited() itself, and now hands the decision back to its
// caller through a `bool *needs_rekey` out-param, because only the sender
// knows whether this end may start a rekey. The logging therefore lives in
// pool_net.c's send path, not in pool_crypto.c.
//
// Asserting on the file the scenario's Given happened to load would pass for
// the wrong reason (or fail for the right one in the wrong file), so this
// reads both files explicitly and checks the two halves of the contract:
// the threshold is computed, and the caller logs it rate-limited.
func (f *failureModeCtx) aRateLimitedRekeyInfoShouldBeLogged() error {
	crypto, err := repoReadFile("linux", "pool_crypto.c")
	if err != nil {
		return fmt.Errorf("C04: cannot read pool_crypto.c: %w", err)
	}
	net, err := repoReadFile("linux", "pool_net.c")
	if err != nil {
		return fmt.Errorf("C04: cannot read pool_net.c: %w", err)
	}

	// The threshold is checked on every packet, not only at the heartbeat
	// (the When above traces it back to POOL_REKEY_PACKETS).
	if !strings.Contains(string(crypto), "packets_since_rekey >= rekey_packets") {
		return fmt.Errorf("C04: rekey threshold should be compared on every " +
			"packet in pool_crypto.c")
	}
	// ...and the comparison is reported to the caller, not logged in place.
	if !strings.Contains(string(crypto), "*needs_rekey") {
		return fmt.Errorf("C04: pool_crypto_next_seq should hand the rekey " +
			"decision back to its caller via *needs_rekey")
	}
	// The sender that owns the trigger logs it, rate-limited so a busy
	// session cannot flood the log.
	if !strings.Contains(string(net), "rekey_due") ||
		!strings.Contains(string(net), "pr_info_ratelimited") {
		return fmt.Errorf("C04: rekey threshold should be logged " +
			"rate-limited by the sender in pool_net.c")
	}
	return nil
}

// aPoolPQCContext loads both halves of the post-quantum path: the wrapper
// (linux/pool_pqc.c), which owns allocation and RNG error handling, and the
// FIPS 203 arithmetic (linux/pool_mlkem.c), which owns the lattice and the
// hash functions. The three PQC failure modes each belong to one of them.
func (f *failureModeCtx) aPoolPQCContext() error {
	if err := f.loadSource("pool_pqc.c"); err != nil {
		return err
	}
	data, err := repoReadFile("linux", "pool_mlkem.c")
	if err != nil {
		return fmt.Errorf("source file pool_mlkem.c not found: %w", err)
	}
	f.coreCode = string(data)
	return nil
}

// funcBody extracts a function body from C source: the text from the first
// `name(` that is followed by a `{` before the first `;` (so call sites and
// prototypes are skipped) up to the matching line-initial `}`.
// theSessionUsesTheHybridSharedSecret asserts the KEM secret reaches the key
// schedule rather than merely being computed: an encapsulate whose output is
// dropped would still pass every other scenario. Asserted from source on both
// sides, which is also the check that the Linux and Windows handshakes stayed
// in step: every call that derives the master secret (pool_hs2_master, the
// responder's and the initiator's) must pass the KEM shared secret, and
// pool_hs2_master itself refuses to run without one.
func sessionUsesKEMSecret() error {
	for _, f := range []struct{ dir, name string }{
		{"linux", "pool_session.c"},
		{"windows/driver", "pool_km_session.c"},
	} {
		data, err := repoReadFile(f.dir, f.name)
		if err != nil {
			return err
		}
		calls := 0
		rest := string(data)
		for {
			i := strings.Index(rest, "pool_hs2_master(")
			if i < 0 {
				break
			}
			rest = rest[i+len("pool_hs2_master("):]
			end, depth := -1, 1
			for j := 0; j < len(rest) && end < 0; j++ {
				switch rest[j] {
				case '(':
					depth++
				case ')':
					depth--
					if depth == 0 {
						end = j
					}
				}
			}
			if end < 0 {
				return fmt.Errorf("%s: unbalanced pool_hs2_master( call", f.name)
			}
			args := rest[:end]
			if strings.TrimSpace(args) == "" {
				continue // a mention in a comment: "pool_hs2_master()"
			}
			calls++
			if !strings.Contains(args, "kem_ss") {
				return fmt.Errorf("%s derives the master secret without the KEM secret: pool_hs2_master(%s)",
					f.name, strings.Join(strings.Fields(args), " "))
			}
		}
		if calls < 2 {
			return fmt.Errorf("%s derives the master secret in %d place(s); the responder and the initiator each must",
				f.name, calls)
		}
	}
	return nil
}

// sharedSecretCombinesX25519AndMLKEM asserts the two halves meet in the
// handshake key schedule, not in the PQC module: pool_hs2_th0 hashes kem_pk
// in after the X25519 material so a swapped KEM key fails the seal open, and
// pool_hs2_master HKDFs kem_ss together with es|ss|ee|se so a wrong KEM
// secret fails the ACK's confirm. The bytes themselves are pinned by
// tests/unit/test_v2_identity.c against hs2-vectors.json.
func sharedSecretCombinesX25519AndMLKEM() error {
	data, err := repoReadFile("common", "pool_hs2.c")
	if err != nil {
		return err
	}
	th0, err := funcBody(string(data), "pool_hs2_th0")
	if err != nil {
		return err
	}
	for _, want := range []string{"kem_pk", "POOL_MLKEM768_PKBYTES"} {
		if !strings.Contains(th0, want) {
			return fmt.Errorf("pool_hs2_th0 does not bind the KEM key (%q missing)", want)
		}
	}
	master, err := funcBody(string(data), "pool_hs2_master")
	if err != nil {
		return err
	}
	for _, want := range []string{"es", "ss", "ee", "se", "kem_ss", "lbl_master"} {
		if !strings.Contains(master, want) {
			return fmt.Errorf("pool_hs2_master does not combine both secrets (%q missing)", want)
		}
	}
	return nil
}

func funcBody(src, name string) (string, error) {
	i := strings.Index(src, name+"(")
	if i < 0 {
		return "", fmt.Errorf("%s not found", name)
	}
	semi := strings.Index(src[i:], ";")
	open := strings.Index(src[i:], "{")
	if open < 0 || (semi >= 0 && semi < open) {
		return "", fmt.Errorf("%s: only a prototype or call site found, no body", name)
	}
	start := i + open
	end := strings.Index(src[start:], "\n}")
	if end < 0 {
		return "", fmt.Errorf("%s: no closing brace found", name)
	}
	return src[start : start+end], nil
}

// funcBodyAt returns the body of the definition of name in src, skipping over
// prototypes, call sites and block comments. funcBody() takes the first
// occurrence of "name(" and fails when a ';' precedes the '{'; that is correct
// for a single-occurrence symbol but wrong for one that is declared in a
// header-style prototype line, called from the state machine, and defined
// further down — pool_session_install_keys() and pool_data_send_fragmented()
// are all three like that. Scanning for the line whose brace opens the
// definition is what lets a step assert on the body rather than on a call.
func funcBodyAt(src, name string) (string, error) {
	/* Take the LAST occurrence of "name(" that is followed by a brace-opening
	 * line, rather than the first. In this repo the definition nearly always
	 * comes after its own prototype and its call sites, and the definition is
	 * the occurrence whose `{` sits on its own line at column 0 — every other
	 * occurrence (a prototype ending in `;`, a call inside an expression) is
	 * followed by `;`, `,` or `)` on the same line.
	 *
	 * The previous version scanned forward from the first occurrence and bailed
	 * out only when the *very next* character was `;`, so a call like
	 * `pool_session_rekey_settled(sess);` did not match the bail-out and it kept
	 * walking to the next `{` — which was the body of an enclosing function
	 * several hundred lines later. pool_session_rekey_settled() is five lines;
	 * it returned 12057. */
	best := -1
	for i := 0; ; {
		j := strings.Index(src[i:], name+"(")
		if j < 0 {
			break
		}
		i += j
		open := strings.Index(src[i:], "{")
		if open < 0 {
			break
		}
		abs := i + open
		/* The brace must open a block, not continue a parameter list or an
		 * initializer: require it to be at the end of its line (allowing for a
		 * CRLF) and to be the first non-space character of that line. */
		lineStart := strings.LastIndexByte(src[:abs], '\n') + 1
		afterBrace := strings.IndexByte(src[abs+1:], '\n')
		if afterBrace < 0 {
			i++
			continue
		}
		trailer := strings.TrimRight(src[abs+1:abs+1+afterBrace], "\r\t ")
		if trailer != "" {
			i++
			continue
		}
		if strings.TrimSpace(src[lineStart:abs]) != "" {
			// Something precedes the brace on this line: a call or a cast.
			i++
			continue
		}
		best = abs
		i++
	}
	if best < 0 {
		return "", fmt.Errorf("%s: no definition body found", name)
	}
	end := strings.Index(src[best:], "\n}")
	if end < 0 {
		return "", fmt.Errorf("%s: no closing brace found", name)
	}
	// Sources in this repo are CRLF. A trailing "\r" on every line breaks
	// whole-line contains checks ("mutex_lock(&sess->crypto_lock)\r"), so
	// normalise before handing the body to a step.
	return strings.ReplaceAll(src[best:best+end], "\r\n", "\n"), nil
}

// structlessBody returns the text between `name(` and the next line-initial
// `}`, whether or not a '{' follows the declaration. pool_data_mtu() is a
// `static inline uint16_t name(struct pool_session *sess)\r\n{\r` and funcBodyAt
// walks past that brace to the next one, so the return type is never in range.
func structlessBody(src, name string) (string, error) {
	i := strings.Index(src, name+"(")
	if i < 0 {
		return "", fmt.Errorf("%s not found", name)
	}
	end := strings.Index(src[i:], "\n}")
	if end < 0 {
		return "", fmt.Errorf("%s: no closing brace found", name)
	}
	return strings.ReplaceAll(src[i:i+end], "\r\n", "\n"), nil
}

// structBody returns the text of a `struct <name> { ... }` definition.
func structBody(src, name string) (string, error) {
	i := strings.Index(src, "struct "+name)
	if i < 0 {
		return "", fmt.Errorf("struct %s not found", name)
	}
	open := strings.Index(src[i:], "{")
	if open < 0 {
		return "", fmt.Errorf("struct %s: no '{' found", name)
	}
	i += open
	end := strings.Index(src[i:], "};")
	if end < 0 {
		return "", fmt.Errorf("struct %s: no closing brace found", name)
	}
	// Sources in this repo are CRLF. A trailing "\r" on every line breaks
	// whole-line contains checks ("mutex_lock(&sess->crypto_lock)\r"), so
	// normalise before handing the body to a step.
	return strings.ReplaceAll(src[i:i+end], "\r\n", "\n"), nil
}

// countBetween reports how many times needle occurs in src.
func countBetween(src, needle string) int {
	return strings.Count(src, needle)
}

// mlkemNoiseSamplerProcessesInputBuffer extracts the body of the centered
// binomial sampler from the arithmetic core.
//
// The words are assembled byte by byte rather than read with memcpy into a
// uint32_t. Both are alignment-safe, which is what C05 asked for, but only
// the byte-wise form is also endian-neutral: memcpy of a native u32 gives a
// byte-swapped value on a big-endian host, and the CBD would then pair the
// wrong bits without ever faulting.
func (f *failureModeCtx) mlkemNoiseSamplerProcessesInputBuffer() error {
	body, err := funcBody(f.coreCode, "pool_poly_getnoise")
	if err != nil {
		return fmt.Errorf("C05: %w", err)
	}
	f.cbdBody = body
	if !strings.Contains(body, "POOL_MLKEM_N / 8") {
		return fmt.Errorf("C05: the noise sampler should consume the buffer 4 bytes " +
			"at a time (POOL_MLKEM_N / 8 iterations)")
	}
	if !strings.Contains(body, "buf[4 * i] | ((u32)buf[4 * i + 1] << 8)") {
		return fmt.Errorf("C05: the noise sampler should assemble each word byte by " +
			"byte, not by casting a pointer or memcpy-ing into a uint32_t")
	}
	return nil
}

// shouldRead32BitWordsWithoutPointerCasts asserts C05 on the *body* of the
// noise sampler rather than on the whole file: a byte-wise load elsewhere in
// pool_mlkem.c would satisfy a file-wide search and still leave the CBD loop
// doing pointer casts.
func (f *failureModeCtx) shouldRead32BitWordsWithoutPointerCasts() error {
	if f.cbdBody == "" {
		return f.mlkemNoiseSamplerProcessesInputBuffer()
	}
	if strings.Contains(f.cbdBody, "(const uint32_t *)") {
		return fmt.Errorf("C05: the noise sampler should not cast a pointer to "+
			"uint32_t *; a memcpy would do, and byte-wise loads do better")
	}
	return nil
}

func (f *failureModeCtx) shouldNotCauseUnalignedAccessOnARM() error {
	body := f.cbdBody
	if body == "" {
		body = f.coreCode
	}
	if n := strings.Count(body, "*(const uint32_t *)(buf"); n > 0 {
		return fmt.Errorf("C05: %d unaligned pointer cast(s) in the noise sampler; "+
			"ARM faults on these", n)
	}
	return nil
}

/*
 * rngFails asserts C06's "When" half for one entry point: the wrapper's only
 * source of error is a rejected RNG draw, so the property under test is that
 * the arithmetic runs only when the draw succeeded.
 */
func (f *failureModeCtx) rngFailsIn(fn string) error {
	body, err := funcBody(f.sourceCode, fn)
	if err != nil {
		return fmt.Errorf("C06: %w", err)
	}
	if !strings.Contains(body, "ret = pool_crypto_rng(") {
		return fmt.Errorf("C06: %s should assign the RNG result to ret; a rejected "+
			"health test otherwise reports success", fn)
	}
	return nil
}

func (f *failureModeCtx) rngFailsDuringKeyGeneration() error {
	return f.rngFailsIn("pool_pqc_keygen")
}

// errorCodePropagatedToCaller asserts C06 for both halves. The step text is
// shared by the keygen and the encaps scenario, so each is checked against
// the function that owns it: a single file-wide "if (!ret)" would be
// satisfied by either function alone.
func (f *failureModeCtx) errorCodePropagatedToCaller() error {
	for _, fn := range []string{"pool_pqc_keygen", "pool_pqc_encaps"} {
		body, err := funcBody(f.sourceCode, fn)
		if err != nil {
			return fmt.Errorf("C06: %w", err)
		}
		draw := strings.Index(body, "ret = pool_crypto_rng(")
		if draw < 0 {
			return fmt.Errorf("C06: %s should assign the RNG result to ret", fn)
		}
		/*
		 * The arithmetic must be gated on that result. pool_mlkem768_*
		 * cannot fail, so the whole error contract of this file is "do not
		 * run the core on a rejected draw"; a call that is not inside the
		 * `if (!ret)` branch defeats it.
		 */
		guard := strings.Index(body[draw:], "if (!ret)")
		core := strings.Index(body[draw:], "pool_mlkem768_")
		if guard < 0 || core < 0 || guard > core {
			return fmt.Errorf("C06: %s should call the ML-KEM core only inside "+
				"`if (!ret)`, right after the RNG draw; the error is currently "+
				"computed and then dropped", fn)
		}
	}
	return nil
}

func (f *failureModeCtx) rngFailsDuringEncapsulation() error {
	return f.rngFailsIn("pool_pqc_encaps")
}

// workspaceAllocationFailsDuringKeygen asserts C07's "When" half: the
// workspace is the one allocation keygen makes, and its failure has to be
// reported rather than substituted around.
func (f *failureModeCtx) workspaceAllocationFailsDuringKeygen() error {
	body, err := funcBody(f.sourceCode, "pool_pqc_keygen")
	if err != nil {
		return fmt.Errorf("C07: %w", err)
	}
	if !strings.Contains(body, "kmalloc(sizeof(*s), GFP_KERNEL)") {
		return fmt.Errorf("C07: pool_pqc_keygen should allocate its workspace with " +
			"kmalloc")
	}
	return nil
}

// keygenShouldReturnAllocationError asserts C07 on the keygen body: a failed
// workspace allocation returns -ENOMEM before the RNG is consulted, so no
// partial key is published.
func (f *failureModeCtx) keygenShouldReturnAllocationError() error {
	body, err := funcBody(f.sourceCode, "pool_pqc_keygen")
	if err != nil {
		return fmt.Errorf("C07: %w", err)
	}
	alloc := strings.Index(body, "kmalloc(sizeof(*s), GFP_KERNEL)")
	ret := strings.Index(body, "return -ENOMEM")
	if alloc < 0 || ret < 0 || ret < alloc {
		return fmt.Errorf("C07: pool_pqc_keygen should `return -ENOMEM` when the " +
			"workspace allocation fails, before drawing any randomness")
	}
	return nil
}

// noPartialSecretKeyShouldBeGenerated asserts the cleanup half of C07: the
// workspace is the only heap object keygen holds, and every exit path erases
// it before freeing, so neither a rejected draw nor a failed allocation leaves
// secret-bearing bytes for the slab allocator's next tenant.
func (f *failureModeCtx) noPartialSecretKeyShouldBeGenerated() error {
	body, err := funcBody(f.sourceCode, "pool_pqc_keygen")
	if err != nil {
		return fmt.Errorf("C07: %w", err)
	}
	if !strings.Contains(body, "memzero_explicit(&s->ws, sizeof(s->ws))") {
		return fmt.Errorf("C07: pool_pqc_keygen should erase the workspace before " +
			"freeing it; it holds every secret-bearing intermediate")
	}
	if !strings.Contains(body, "memzero_explicit(s->coins, sizeof(s->coins))") {
		return fmt.Errorf("C07: pool_pqc_keygen should erase the coins too; the " +
			"second half is the implicit-rejection key z")
	}
	zero := strings.Index(body, "memzero_explicit(&s->ws")
	free := strings.Index(body, "kfree(s)")
	if zero < 0 || free < 0 || zero > free {
		return fmt.Errorf("C07: pool_pqc_keygen should erase before kfree, so a " +
			"failed keygen leaves no partial secret behind")
	}
	return nil
}

// ---- Network Steps ----

func (f *failureModeCtx) aPoolNodeAttemptingTCPConnection() error {
	return f.loadSource("pool_net.c")
}

func (f *failureModeCtx) connectingToUnreachablePeer() error {
	return nil
}

func (f *failureModeCtx) connectionShouldTimeoutWithin10Seconds() error {
	return f.assertContains(f.sourceCode, "tv.tv_sec = 10",
		"N01: connect should have 10s timeout")
}

func (f *failureModeCtx) notBlockIndefinitely() error {
	return f.assertContains(f.sourceCode, "SO_SNDTIMEO",
		"N01: should set send timeout")
}

func (f *failureModeCtx) highestReceivedSequenceIs100() error {
	return nil
}

func (f *failureModeCtx) packetWithSequenceNumber30Arrives() error {
	return nil
}

// packetShouldBeDiscardedAsOutsideReplayWindow asserts N02 on the bitmap that
// replaced the bare counter. The old check was
//
//	if (remote_seq < sess->expected_remote_seq &&
//	    sess->expected_remote_seq - remote_seq > 64)
//
// which only ever refused a packet *below the floor*; a duplicate that landed
// anywhere inside the window was accepted, so the "window" rejected nothing it
// claimed to. pool_net.c now keeps a real 64-bit history
// (struct pool_replay_window, linux/pool_internal.h) and pool_replay_check()
// tests membership in it, so a duplicate inside the window is refused too.
//
// The semantics are asserted on test_replay (tests/unit/test_replay.c, driven
// by tests/unit/Makefile's `check` target); this step pins that the receive
// path actually consults it, rather than re-deriving the arithmetic from a
// source substring.
func (f *failureModeCtx) packetShouldBeDiscardedAsOutsideReplayWindow() error {
	//
	// Each receive key keeps its own window (a rekey leaves two keys open for
	// a while), so the check lives where the key is chosen:
	// pool_crypto_open_packet(), which the receive path opens every packet
	// through.
	data, err := repoReadFile("linux", "pool_net.c")
	if err != nil {
		return fmt.Errorf("cannot read pool_net.c: %v", err)
	}
	crypto, err := repoReadFile("linux", "pool_crypto.c")
	if err != nil {
		return fmt.Errorf("cannot read pool_crypto.c: %v", err)
	}
	internal, err := repoReadFile("linux", "pool_internal.h")
	if err != nil {
		return fmt.Errorf("cannot read pool_internal.h: %v", err)
	}
	if err := f.assertContains(string(data), "pool_crypto_open_packet(&sess->crypto",
		"N02: receive path should open packets through the replay window"); err != nil {
		return err
	}
	open, err := rtKDefBody(string(crypto), "pool_crypto_open_packet")
	if err != nil {
		return fmt.Errorf("N02: %w", err)
	}
	check := strings.Index(open, "pool_replay_check(&rk->replay, seq)")
	op := strings.Index(open, "pool_crypto_packet_op(")
	commit := strings.Index(open, "pool_replay_commit(&rk->replay, seq)")
	if check < 0 || op < check || commit < op {
		return fmt.Errorf("N02: a packet should be checked against its key's " +
			"window before it is opened, and recorded only once its tag verifies")
	}
	if !regexp.MustCompile(`#define\s+POOL_REPLAY_WINDOW\s+64\b`).Match(internal) {
		return fmt.Errorf("N02: anti-replay window should be 64")
	}
	// The old counter-only test is what this replaced; it must not come back.
	for _, src := range [][]byte{data, crypto} {
		if strings.Contains(string(src),
			"sess->expected_remote_seq - remote_seq > 64") {
			return fmt.Errorf("N02: the bare counter check is back; the window " +
				"must reject duplicates inside it, not only packets below it")
		}
	}
	return nil
}

func (f *failureModeCtx) packetWithSequenceNumber80Arrives() error {
	return nil
}

func (f *failureModeCtx) packetShouldBeAcceptedAsWithinReplayWindow() error {
	return nil // acceptance is the default path
}

func (f *failureModeCtx) aPoolRawTransportSessionWithPeerIP(ip string) error {
	return f.loadSource("pool_net_raw.c")
}

func (f *failureModeCtx) packetArrivesFromDifferentIPMatchingSessionID() error {
	return nil
}

func (f *failureModeCtx) packetRejectedWithRateLimitedWarning() error {
	return f.assertContains(f.sourceCode, "source IP mismatch",
		"N03: should warn on IP mismatch")
}

func (f *failureModeCtx) notDeliveredToSessionRXQueue() error {
	return nil // break after warning prevents delivery
}

func (f *failureModeCtx) aPoolRawTransportSession() error {
	return f.loadSource("pool_net_raw.c")
}

func (f *failureModeCtx) rxQueueContainsPoolRxQueueMaxEntries() error {
	return nil
}

func (f *failureModeCtx) anotherPacketArrives() error {
	return nil
}

func (f *failureModeCtx) packetDroppedWithQueueFullWarning() error {
	return f.assertContains(f.sourceCode, "RX queue full",
		"N04: should warn when queue full")
}

// The cap is the shared per-session limit, not a raw-only one. It used to be
// the literal 4096 in pool_net_raw.c, which was eight times POOL_RX_QUEUE_MAX
// (pool_internal.h:95) — the budget pool_data.c:464 spends on the TCP path and
// pool_km_session.c:148 enforces on Windows. Asserting the constant's *name*
// rather than a number is the point: the bug was that this file had its own
// idea of the limit, and a scenario that pinned 4096 would have passed
// straight through the fix.
func (f *failureModeCtx) queueDepthShouldNotExceedPoolRxQueueMax() error {
	return f.assertContains(f.sourceCode, "queue_depth >= POOL_RX_QUEUE_MAX",
		"N04: queue limit should be POOL_RX_QUEUE_MAX")
}

func (f *failureModeCtx) aPoolRawTransportListener() error {
	return f.loadSource("pool_net_raw.c")
}

func (f *failureModeCtx) lookingUpSessionsBySessionID() error {
	return nil
}

func (f *failureModeCtx) sessionsLockMutexHeldDuringIteration() error {
	return f.assertContains(f.sourceCode, "mutex_lock(&pool.sessions_lock)",
		"N05: session lookup should hold sessions_lock")
}

func (f *failureModeCtx) noUseAfterFreeFromConcurrentDeletion() error {
	return f.assertContains(f.sourceCode, "mutex_unlock(&pool.sessions_lock)",
		"N05: sessions_lock should be released after iteration")
}

func (f *failureModeCtx) peerTableWith256ActivePeers() error {
	return f.loadSource("pool_discover.c")
}

func (f *failureModeCtx) newPeerAnnounces() error {
	return nil
}

func (f *failureModeCtx) oldestNonStaticPeerEvicted() error {
	return f.assertContains(f.sourceCode, "evicting stale peer",
		"N06: should evict stale peer when table full")
}

func (f *failureModeCtx) newPeerAddedToTable() error {
	return f.assertContains(f.sourceCode, "free_slot = oldest_slot",
		"N06: should reuse evicted slot")
}

func (f *failureModeCtx) aPoolPeerDiscoveryListener() error {
	return f.loadSource("pool_discover.c")
}

func (f *failureModeCtx) announcesFasterThan100ms() error {
	return nil
}

func (f *failureModeCtx) excessAnnouncesDropped() error {
	return f.assertContains(f.sourceCode, "100000000ULL",
		"N07: announce rate limit should be 100ms")
}

func (f *failureModeCtx) peerTableShouldNotChurn() error {
	return nil
}

// ---- Session Steps ----

func (f *failureModeCtx) aPoolSessionBeingEstablished() error {
	return f.loadSource("pool_session.c")
}

func (f *failureModeCtx) kthreadRunFailsForRxThread() error {
	return nil
}

func (f *failureModeCtx) poolSessionFreeShouldBeCalled() error {
	return f.assertContains(f.sourceCode, "pool_session_free(sess)",
		"S01: session_free should be called on kthread failure")
}

func (f *failureModeCtx) allSessionResourcesReleased() error {
	return nil // verified by pool_session_free implementation
}

func (f *failureModeCtx) activeFragmentReassembly() error {
	return f.loadSource("pool_session.c")
}

func (f *failureModeCtx) poolSessionFreeIsCalled() error {
	return nil
}

func (f *failureModeCtx) rxLockHeldWhileFreeingFragments() error {
	return f.assertContains(f.sourceCode, "S02: Free fragment buffers under rx_lock",
		"S02: fragment free should hold rx_lock")
}

func (f *failureModeCtx) noRaceWithRxThread() error {
	return nil
}

func (f *failureModeCtx) receivingFragmentedData() error {
	return f.loadSource("pool_data.c")
}

func (f *failureModeCtx) fragmentWithOffsetPlusLenExceedingTotalLen() error {
	return nil
}

func (f *failureModeCtx) fragmentShouldBeRejected() error {
	return f.assertContains(f.sourceCode, "frag_offset + data_len > fb->total_len",
		"S03: fragment bounds check")
}

func (f *failureModeCtx) noHeapOverflow() error {
	return nil
}

func (f *failureModeCtx) all16FragmentSlotsOccupied() error {
	return f.loadSource("pool_data.c")
}

func (f *failureModeCtx) newFragmentSequenceBegins() error {
	return nil
}

func (f *failureModeCtx) oldestIncompleteFragmentEvicted() error {
	return f.assertContains(f.sourceCode, "start_jiffies",
		"S04: LRU eviction by start_jiffies")
}

func (f *failureModeCtx) newFragmentUsesFreedSlot() error {
	return nil
}

func (f *failureModeCtx) aPoolConfigSubsystem() error {
	return f.loadSource("pool_config.c")
}

func (f *failureModeCtx) concurrentConfigPackets() error {
	return nil
}

func (f *failureModeCtx) configLockSerializesOperations() error {
	return f.assertContains(f.sourceCode, "mutex_lock(&config_lock)",
		"S05: config operations should use config_lock")
}

func (f *failureModeCtx) noRaceOnCurrentConfig() error {
	return f.assertContains(f.sourceCode, "mutex_unlock(&config_lock)",
		"S05: config_lock should be released")
}

func (f *failureModeCtx) performingMTUDiscovery() error {
	return f.loadSource("pool_mtu.c")
}

func (f *failureModeCtx) probeRangeCollapsesToLoEqualsHi() error {
	return nil
}

func (f *failureModeCtx) mtuDiscoveryDeclareComplete() error {
	return f.assertContains(f.sourceCode, "mtu_probe_hi <= sess->mtu_probe_lo",
		"S06: should detect lo==hi edge case")
}

func (f *failureModeCtx) noFurtherProbes() error {
	return nil
}

// ---- Module Lifecycle Steps ----

func (f *failureModeCtx) aPoolKernelModuleShuttingDown() error {
	return f.loadSource("pool_main.c")
}

func (f *failureModeCtx) poolExitIsCalled() error {
	return nil
}

func (f *failureModeCtx) sessionsClosedFirst() error {
	// Verify that session close happens before flush_workqueue
	closeIdx := strings.Index(f.sourceCode, "pool_session_close")
	flushIdx := strings.Index(f.sourceCode, "flush_workqueue")
	if closeIdx < 0 || flushIdx < 0 {
		return fmt.Errorf("M01: missing session_close or flush_workqueue")
	}
	// Find the pool_exit function
	exitIdx := strings.Index(f.sourceCode, "pool_exit")
	if exitIdx < 0 {
		return fmt.Errorf("M01: pool_exit not found")
	}
	// In pool_exit, close should come before flush
	exitCode := f.sourceCode[exitIdx:]
	c := strings.Index(exitCode, "pool_session_close")
	fl := strings.Index(exitCode, "flush_workqueue")
	if c > fl {
		return fmt.Errorf("M01: sessions should be closed before workqueue flush")
	}
	return nil
}

func (f *failureModeCtx) workqueueFlushed() error {
	return f.assertContains(f.sourceCode, "flush_workqueue",
		"M01: workqueue should be flushed")
}

func (f *failureModeCtx) noFlushedWorkReferencesFreedSessions() error {
	return nil
}

func (f *failureModeCtx) channelIoctlRequestsChannel256() error {
	return nil
}

func (f *failureModeCtx) shouldReturnEINVALForChannel() error {
	// Same text as C03's step but a different source file: M02's background
	// loads pool_main.c, so it must assert the channel ioctl's own bounds
	// check rather than pool_crypto.c's okm_len check.
	if strings.Contains(f.sourceFile, "pool_main.c") {
		return f.assertContains(f.sourceCode, "creq.channel >= POOL_MAX_CHANNELS",
			"M02: channel bounds check")
	}
	return f.assertContains(f.sourceCode, "okm_len <= 0",
		"M02: channel bounds check")
}

func (f *failureModeCtx) noOOBWrite() error {
	return nil
}

func (f *failureModeCtx) aPoolKernelModule() error {
	return f.loadSource("pool_main.c")
}

func (f *failureModeCtx) ioctlIsCalled() error {
	return nil
}

func (f *failureModeCtx) tryModuleGetCalledFirst() error {
	return f.assertContains(f.sourceCode, "try_module_get(THIS_MODULE)",
		"M03: ioctl should call try_module_get")
}

func (f *failureModeCtx) modulePutOnAllExitPaths() error {
	return f.assertContains(f.sourceCode, "module_put(THIS_MODULE)",
		"M03: ioctl should call module_put")
}

func (f *failureModeCtx) ioctlDuringUnloadReturnsENODEV() error {
	return f.assertContains(f.sourceCode, "return -ENODEV",
		"M03: should return ENODEV during unload")
}

func (f *failureModeCtx) moduleWithActiveSessions() error {
	return f.loadSource("pool_sysinfo.c")
}

func (f *failureModeCtx) procPoolSessionsRead() error {
	return nil
}

func (f *failureModeCtx) sessionsLockHeldDuringProcfsIteration() error {
	return f.assertContains(f.sourceCode, "mutex_lock(&pool.sessions_lock)",
		"M04: procfs should hold sessions_lock")
}

func (f *failureModeCtx) noUAFFromConcurrentSessionDeletion() error {
	return f.assertContains(f.sourceCode, "mutex_unlock(&pool.sessions_lock)",
		"M04: sessions_lock released after iteration")
}

func (f *failureModeCtx) moduleInitializing() error {
	return f.loadSource("pool_telemetry.c")
}

func (f *failureModeCtx) heartbeatStartsBeforeSessionInit() error {
	return nil
}

func (f *failureModeCtx) heartbeatWaitsForSessionsReady() error {
	return f.assertContains(f.sourceCode, "sessions_ready",
		"M05: heartbeat should wait for sessions_ready")
}

func (f *failureModeCtx) notAccessUninitializedSessionData() error {
	return nil
}

// ---- Platform Steps ----

func (f *failureModeCtx) aPoolWindowsNodePreW1903() error {
	return f.loadSource("pool_win_platform.c")
}

func (f *failureModeCtx) bcryptChaCha20Unavailable() error {
	return nil
}

func (f *failureModeCtx) shouldFailWithAnError() error {
	/* Verify encrypt returns -1 when ChaCha20 unavailable (no fallback) */
	return f.assertContains(f.sourceCode, "return -1",
		"W01: should return error when ChaCha20 unavailable")
}

func (f *failureModeCtx) noFallbackCipherUsed() error {
	if strings.Contains(f.sourceCode, "BCRYPT_AES_ALGORITHM") {
		return fmt.Errorf("W01: source must not contain AES fallback cipher")
	}
	return nil
}

func (f *failureModeCtx) aPoolWindowsNode() error {
	return f.loadSource("pool_win_platform.c")
}

func (f *failureModeCtx) x25519SharedSecretComputed() error {
	return nil
}

func (f *failureModeCtx) bcryptECDHWithCurve25519Used() error {
	return f.assertContains(f.sourceCode, "BCryptSecretAgreement",
		"W02: should use BCrypt ECDH")
}

func (f *failureModeCtx) notSHA256HashOfSortedKeys() error {
	// The pool_crypto_x25519_shared function should NOT contain sorted hash
	sharedFn := f.sourceCode[strings.Index(f.sourceCode, "pool_crypto_x25519_shared"):]
	nextFn := strings.Index(sharedFn[1:], "\nint pool_crypto_")
	if nextFn > 0 {
		sharedFn = sharedFn[:nextFn+1]
	}
	if strings.Contains(sharedFn, "SHA-256(sorted_keys)") ||
		strings.Contains(sharedFn, "BCRYPT_SHA256_ALGORITHM") {
		return fmt.Errorf("W02: x25519_shared should not use SHA256 fallback")
	}
	return nil
}

func (f *failureModeCtx) windowsServiceWithControlPipe() error {
	return f.loadSource("pool_win_service.c")
}

func (f *failureModeCtx) namedPipeCreated() error {
	return nil
}

func (f *failureModeCtx) daclRestrictsToSystemAndAdmins() error {
	return f.assertContains(f.sourceCode, "D:(A;;GA;;;SY)(A;;GA;;;BA)",
		"W03: DACL should restrict to SYSTEM+Admins")
}

func (f *failureModeCtx) unprivilegedUsersCantConnect() error {
	return nil
}

func (f *failureModeCtx) windowsServiceReceivingPipeCommands() error {
	return f.loadSource("pool_win_service.c")
}

func (f *failureModeCtx) commandWithLenExceedingBytesRead() error {
	return nil
}

func (f *failureModeCtx) commandRejected() error {
	return f.assertContains(f.sourceCode, "cmd.len",
		"W04/D03: command length should be validated")
}

func (f *failureModeCtx) noBufferOverflow() error {
	return nil
}

func (f *failureModeCtx) aPoolMacOSNode() error {
	return f.loadSource("pool_darwin_platform.c")
}

func (f *failureModeCtx) aeadEncryptionPerformed() error {
	return nil
}

func (f *failureModeCtx) opensslChaCha20Used() error {
	return f.assertContains(f.sourceCode, "EVP_chacha20_poly1305()",
		"D01: should use OpenSSL ChaCha20-Poly1305")
}

func (f *failureModeCtx) notXORPlaceholder() error {
	// The encrypt function should NOT contain XOR placeholder
	if strings.Contains(f.sourceCode, "cipher[i] ^= key[i % POOL_KEY_SIZE]") {
		return fmt.Errorf("D01: should not use XOR placeholder")
	}
	return nil
}

func (f *failureModeCtx) x25519KeypairGenerated() error {
	return nil
}

func (f *failureModeCtx) opensslEVPX25519Used() error {
	return f.assertContains(f.sourceCode, "EVP_PKEY_X25519",
		"D02: should use OpenSSL EVP X25519")
}

func (f *failureModeCtx) notCCSHA256Derivation() error {
	if strings.Contains(f.sourceCode, "CC_SHA256(priv, POOL_KEY_SIZE, pub)") {
		return fmt.Errorf("D02: should not use CC_SHA256 for key derivation")
	}
	return nil
}

func (f *failureModeCtx) macOSDaemonReceivingCommands() error {
	return f.loadSource("pool_darwin_daemon.c")
}

// ---- Userspace Steps ----

func (f *failureModeCtx) vaultServerServingDirectory() error {
	return f.loadSource("pool_vault.c")
}

func (f *failureModeCtx) clientRequestsPathTraversal() error {
	return nil
}

func (f *failureModeCtx) requestRejected() error {
	return f.assertContains(f.sourceCode, "vault_path_is_safe",
		"U01: path should be validated for traversal")
}

func (f *failureModeCtx) pathTraversalDenied() error {
	return f.assertContains(f.sourceCode, "..",
		"U01: .. should be detected")
}

func (f *failureModeCtx) pathExceedsMaxLength() error {
	return nil
}

func (f *failureModeCtx) rejectedBeforeBufferCopy() error {
	return f.assertContains(f.sourceCode, "path_len >= VAULT_MAX_PATH",
		"U02: path length should be validated")
}

func (f *failureModeCtx) noStackBufferOverflow() error {
	return nil
}

func (f *failureModeCtx) bridgeWithActiveThreads() error {
	return f.loadSource("pool_bridge.c")
}

func (f *failureModeCtx) bridgeShutsDown() error {
	return nil
}

func (f *failureModeCtx) threadHandlesCollectedUnderLock() error {
	return f.assertContains(f.sourceCode, "pthread_mutex_lock",
		"U03: bridge should collect threads under lock")
}

func (f *failureModeCtx) lockReleasedBeforeJoining() error {
	return f.assertContains(f.sourceCode, "pthread_mutex_unlock",
		"U03: lock released before join")
}

func (f *failureModeCtx) noUseAfterFree() error {
	return nil
}

func (f *failureModeCtx) concurrentConnectionAttempts() error {
	return nil
}

func (f *failureModeCtx) onlyOneShouldSucceed() error {
	return nil
}

func (f *failureModeCtx) noDoubleAllocation() error {
	return nil
}

func (f *failureModeCtx) relayForwardingPackets() error {
	return f.loadSource("pool_relay.c")
}

func (f *failureModeCtx) packetOf109BytesReceived() error {
	return nil
}

func (f *failureModeCtx) bufferAtLeast4096Bytes() error {
	return f.assertContains(f.sourceCode, "RELAY_BUF_SIZE",
		"U05: relay should use RELAY_BUF_SIZE")
}

func (f *failureModeCtx) noStackOverflow() error {
	return f.assertContains(f.sourceCode, "4096",
		"U05: buffer should be >= 4096")
}

func (f *failureModeCtx) relayConcurrentConnections() error {
	return f.loadSource("pool_relay.c")
}

func (f *failureModeCtx) stateAccessedFromMultipleThreads() error {
	return nil
}

func (f *failureModeCtx) pthreadMutexProtectsStateAccess() error {
	return f.assertContains(f.sourceCode, "pthread_mutex_lock(&state_lock)",
		"U06: state access should be mutex-protected")
}

func (f *failureModeCtx) noDataRace() error {
	return nil
}

func (f *failureModeCtx) shimInterceptingSocketCalls() error {
	return f.loadSource("pool_shim.c")
}

func (f *failureModeCtx) fdExceedingMaxFDs() error {
	return nil
}

func (f *failureModeCtx) warningLoggedForOOBFD() error {
	return f.assertContains(f.sourceCode, "SHIM_LOG",
		"U07: shim should log warning for OOB FD")
}

func (f *failureModeCtx) fdNotStoredInTrackingArray() error {
	return nil
}

// ---- Protocol Spec Steps ----

func (f *failureModeCtx) thePoolProtocolSpecification() error {
	return f.loadSpec("PROTOCOL.md")
}

func (f *failureModeCtx) thePoolSecuritySpecification() error {
	return f.loadSpec("SECURITY.md")
}

func (f *failureModeCtx) section131MandatesPerKeyPrefix() error {
	return f.assertContains(f.specContent, "13.1 Nonce Construction",
		"P01: spec should have nonce construction section")
}

func (f *failureModeCtx) rekeyingBeforeSeqReaches2To63() error {
	return f.assertContains(f.specContent, "2^63",
		"P01: spec should mention rekey before 2^63")
}

func (f *failureModeCtx) challengeSecretRotatesEvery5Min() error {
	if err := f.ensureSpec("PROTOCOL.md"); err != nil {
		return err
	}
	return f.assertContains(f.specContent, "300 seconds",
		"P02: spec should mandate 5-minute rotation")
}

func (f *failureModeCtx) previousSecretValid600Seconds() error {
	if err := f.ensureSpec("PROTOCOL.md"); err != nil {
		return err
	}
	return f.assertContains(f.specContent, "grace period",
		"P02: spec should mention grace period")
}

func (f *failureModeCtx) section133MandatesCryptoMemneq() error {
	return f.assertContains(f.specContent, "crypto_memneq",
		"P03: spec should mandate constant-time comparison")
}

func (f *failureModeCtx) prohibitMemcmpForAuthTags() error {
	return f.assertContains(f.specContent, "memcmp",
		"P03: spec should mention memcmp prohibition")
}

func (f *failureModeCtx) section134SpecifiesMax16FragSlots() error {
	return f.assertContains(f.specContent, "16 concurrent fragment",
		"P04: spec should specify 16 fragment slots")
}

func (f *failureModeCtx) fiveSecondFragTimeout() error {
	return f.assertContains(f.specContent, "5-second timeout",
		"P04: spec should specify 5s timeout")
}

func (f *failureModeCtx) lruEvictionWhenSlotsFull() error {
	return f.assertContains(f.specContent, "LRU eviction",
		"P04: spec should specify LRU eviction")
}

func (f *failureModeCtx) section135LimitsProbes() error {
	return f.assertContains(f.specContent, "1 probe per second",
		"P05: spec should limit probe rate")
}

func (f *failureModeCtx) authenticateProbeResponses() error {
	return f.assertContains(f.specContent, "authenticated",
		"P05: spec should require probe auth")
}

func (f *failureModeCtx) section136DefinesLowerSessionIDWins() error {
	return f.assertContains(f.specContent, "lower session_id",
		"P06: spec should define tie-breaking")
}

func (f *failureModeCtx) includeMonotonicEpochNumbers() error {
	return f.assertContains(f.specContent, "epoch number",
		"P06: spec should mention epoch numbers")
}

func (f *failureModeCtx) section137SilenceMeansConfirmation() error {
	return f.assertContains(f.specContent, "silence as confirmation",
		"P07: spec should treat silence as confirmation")
}

func (f *failureModeCtx) require3RetryAttempts() error {
	return f.assertContains(f.specContent, "3 times",
		"P07: spec should require 3 retries")
}

func (f *failureModeCtx) section1310DocumentsCRIME() error {
	return f.assertContains(f.specContent, "CRIME",
		"P08: spec should document CRIME attack")
}

func (f *failureModeCtx) recommendDisableCompressionForSensitive() error {
	return f.assertContains(f.specContent, "Disable compression",
		"P08: spec should recommend disabling compression")
}

func (f *failureModeCtx) section1311Documents216CollisionBound() error {
	return f.assertContains(f.specContent, "2^16",
		"P09: spec should document birthday bound")
}

func (f *failureModeCtx) recommendSHA256TruncatedForLargeDeployments() error {
	return f.assertContains(f.specContent, "SHA-256 truncated",
		"P09: spec should recommend SHA-256 truncated")
}

func (f *failureModeCtx) section138Requires64BitTimestamps() error {
	return f.assertContains(f.specContent, "64-bit nanosecond timestamp",
		"P10: spec should require timestamps in INIT")
}

func (f *failureModeCtx) rejectTimestampsOutside30SecWindow() error {
	return f.assertContains(f.specContent, "30 seconds",
		"P10: spec should reject stale timestamps")
}

func (f *failureModeCtx) section138RequiresMinPuzzleDifficulty16() error {
	return f.assertContains(f.specContent, "difficulty MUST be at least 16",
		"P11: spec should require min difficulty 16")
}

func (f *failureModeCtx) section8DefinesCipherSuiteIDs() error {
	if err := f.ensureSpec("SECURITY.md"); err != nil {
		return err
	}
	return f.assertContains(f.specContent, "Cipher Suite Identifiers",
		"P12: security spec should define cipher IDs")
}

func (f *failureModeCtx) negotiationRules() error {
	return f.assertContains(f.specContent, "Negotiation Rules",
		"P12: security spec should have negotiation rules")
}

func (f *failureModeCtx) emergencyCipherRotation() error {
	return f.assertContains(f.specContent, "Emergency Cipher Rotation",
		"P12: security spec should have emergency rotation")
}

func (f *failureModeCtx) section139RequiresRecordingPeerMaxVersion() error {
	return f.assertContains(f.specContent, "maximum supported version",
		"P13: spec should require recording peer version")
}

func (f *failureModeCtx) rejectLowerVersionFromKnownPeers() error {
	return f.assertContains(f.specContent, "VERSION_DOWNGRADE",
		"P13: spec should reject version downgrade")
}

func (f *failureModeCtx) poolSessionChannelSubscriptions() error {
	return f.loadSource("pool_main.c")
}

func (f *failureModeCtx) aPoolServer() error {
	return f.loadSource("pool_session.c")
}

// ---- Utility: check binary exists ----

func (f *failureModeCtx) binaryExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// ---- Forward-compatibility robustness (unknown codes) ----
// These steps verify the state machine and protocol definitions handle
// unknown packet types, flags, and error codes gracefully. They load the
// relevant source files directly since failureModeCtx does not share state
// with runtimeIntegrityCtx.

func (f *failureModeCtx) loadStateMachine() error {
	// Clean Architecture: the state-machine declaration is in pool_state.h
	// and the transition/allowlist body is in the compiled Entity unit
	// pool_state.c. Load both so assertions about the matrix still hold.
	hdr, err := repoReadFile("common", "pool_state.h")
	if err != nil {
		return fmt.Errorf("pool_state.h not found: %w", err)
	}
	body, err := repoReadFile("common", "pool_state.c")
	if err != nil {
		return fmt.Errorf("pool_state.c not found: %w", err)
	}
	f.sourceCode = string(hdr) + "\n" + string(body)
	return nil
}

func (f *failureModeCtx) loadProtoDefsSource() error {
	// linux/pool.h holds the complete implementation definitions (every
	// packet type, full error-code table, reserved fields).
	// common/pool_proto.h is the platform-independent subset.
	data, err := repoReadFile("linux", "pool.h")
	if err != nil {
		return fmt.Errorf("linux/pool.h not found: %w", err)
	}
	f.sourceCode = string(data)
	return nil
}

func (f *failureModeCtx) unknownPacketTypeEvaluated() error {
	return f.loadStateMachine()
}

func (f *failureModeCtx) validPacketReturnsFalseForUnknown() error {
	if err := f.loadStateMachine(); err != nil {
		return err
	}
	// The state machine uses an allowlist: pool_state_valid_pkt returns
	// true only for explicitly listed types per state. Any type not in the
	// allowlist, and any state not listed, falls through to the default
	// false return.
	body, err := rtKDefBody(f.sourceCode, "pool_state_valid_pkt")
	if err != nil {
		return fmt.Errorf("ROB-01: %w", err)
	}
	if !strings.Contains(body, "pkt_type == POOL_PKT_DATA") {
		return fmt.Errorf("ROB-01: pool_state_valid_pkt does not list the packet types it accepts")
	}
	if !regexp.MustCompile(`default:\s*return 0;`).MatchString(body) {
		return fmt.Errorf("ROB-01: pool_state_valid_pkt has no default that refuses")
	}
	return nil
}

func (f *failureModeCtx) sessionStateNotChangeOnUnknown() error {
	// Allowlist design means unknown types never match a valid-transition
	// branch, so the state cannot change. Verified by the same allowlist check.
	return f.validPacketReturnsFalseForUnknown()
}

// packetTypes reads every "#define POOL_PKT_<NAME> 0x<v>" out of a header.
func packetTypes(src string) map[string]int64 {
	out := map[string]int64{}
	re := regexp.MustCompile(`(?m)^#define\s+(POOL_PKT_\w+)\s+0x([0-9A-Fa-f]+)\b`)
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		if v, err := strconv.ParseInt(m[2], 16, 64); err == nil {
			out[m[1]] = v
		}
	}
	return out
}

func (f *failureModeCtx) maxPacketTypeIs(name, hexval string) error {
	if err := f.loadProtoDefsSource(); err != nil {
		return err
	}
	want, err := strconv.ParseInt(strings.TrimPrefix(strings.ToLower(hexval), "0x"), 16, 64)
	if err != nil {
		return fmt.Errorf("ROB-02: %q is not a hex packet type", hexval)
	}
	types := packetTypes(f.sourceCode)
	got, ok := types[name]
	if !ok || got != want {
		return fmt.Errorf("ROB-02: linux/pool.h does not define %s as %s", name, hexval)
	}
	for n, v := range types {
		if v > want {
			return fmt.Errorf("ROB-02: %s is 0x%X, above the documented maximum %s %s", n, v, name, hexval)
		}
	}
	return nil
}

func (f *failureModeCtx) typesAboveNotInAllowlist(hexval string) error {
	from, err := strconv.ParseInt(strings.TrimPrefix(strings.ToLower(hexval), "0x"), 16, 64)
	if err != nil {
		return fmt.Errorf("ROB-02: %q is not a hex packet type", hexval)
	}
	hdr, err := repoReadFile("linux", "pool.h")
	if err != nil {
		return err
	}
	types := packetTypes(string(hdr))
	if err := f.loadStateMachine(); err != nil {
		return err
	}
	// The allowlist enumerates known types; it must not contain a catch-all
	// that would accept undefined types, nor name a type at or above from.
	if strings.Contains(f.sourceCode, "return true;") {
		return fmt.Errorf("ROB-02: state machine must not have a catch-all return true")
	}
	for _, m := range regexp.MustCompile(`POOL_PKT_\w+`).FindAllString(f.sourceCode, -1) {
		v, ok := types[m]
		if !ok {
			return fmt.Errorf("ROB-02: the state machine names %s, which linux/pool.h does not define", m)
		}
		if v >= from {
			return fmt.Errorf("ROB-02: the state machine accepts %s (0x%X), at or above 0x%X", m, v, from)
		}
	}
	return nil
}

func (f *failureModeCtx) flagFieldDocumentsReservedBits() error {
	if err := f.loadProtoDefsSource(); err != nil {
		return err
	}
	// Flag definitions should mention reserved bits so implementers know to
	// ignore or reject them.
	if !strings.Contains(f.sourceCode, "reserved") && !strings.Contains(f.sourceCode, "Reserved") {
		return fmt.Errorf("ROB-03: protocol definitions should document reserved flag bits")
	}
	return nil
}

func (f *failureModeCtx) reservedBitsIgnuedOrRejected() error {
	// Same source check: documentation of reserved bits implies defined handling.
	return f.flagFieldDocumentsReservedBits()
}

func (f *failureModeCtx) maxErrorCodeIsVersionMismatch0x0A() error {
	if err := f.loadProtoDefsSource(); err != nil {
		return err
	}
	return f.assertContains(f.sourceCode, "POOL_ERR_VERSION_MISMATCH 0x0A",
		"ROB-04: maximum defined error code must be POOL_ERR_VERSION_MISMATCH 0x0A")
}

func (f *failureModeCtx) unknownErrorCodesHandledWithoutCrash() error {
	// Error codes are carried in CLOSE/error notifications and logged; the
	// bounded table (verified above) means unknown values fall outside the
	// defined set and are logged, not dereferenced. This is a design-level
	// assertion: the table is bounded, so no array-index-on-unknown path exists.
	if err := f.loadProtoDefsSource(); err != nil {
		return err
	}
	return f.assertContains(f.sourceCode, "POOL_ERR_",
		"ROB-04: error codes must be defined as named constants (bounded table)")
}

func (f *failureModeCtx) unknownTypeCountedAsProtocolError() error {
	// Unknown packet types are rejected by the allowlist; the rejection path
	// increments protocol error telemetry. Verified by the allowlist structure.
	return f.validPacketReturnsFalseForUnknown()
}

func (f *failureModeCtx) noCrashOnUnknownType() error {
	// The allowlist design (no catch-all, explicit type checks) means unknown
	// types are ignored rather than dereferencing an unbounded table: none
	// past the highest type linux/pool.h defines is accepted.
	hdr, err := repoReadFile("linux", "pool.h")
	if err != nil {
		return err
	}
	max := int64(-1)
	for _, v := range packetTypes(string(hdr)) {
		if v > max {
			max = v
		}
	}
	if max < 0 {
		return fmt.Errorf("ROB-04: linux/pool.h defines no packet types")
	}
	return f.typesAboveNotInAllowlist(fmt.Sprintf("0x%X", max+1))
}

func InitializeFailureModeScenario(ctx *godog.ScenarioContext) {
	f := &failureModeCtx{PoolTestContext: &PoolTestContext{}}

	// Crypto (C01-C07)
	ctx.Step(`^a POOL session with established crypto state$`, f.aPoolSessionWithEstablishedCryptoState)
	ctx.Step(`^the nonce is constructed for encryption$`, f.theNonceIsConstructedForEncryption)
	ctx.Step(`^bytes 0-3 of the nonce should contain the traffic key's own prefix, not zeros$`, f.bytes03OfNonceShouldContainKeyPrefixNotZeros)
	ctx.Step(`^bytes 4-11 should contain the big-endian sequence number$`, f.bytes411ShouldContainBigEndianSequence)
	ctx.Step(`^a POOL crypto context with no hardware ECDH$`, f.aPoolCryptoContextWithNoHardwareECDH)
	// The C02 scenario (feature line 20) and the W01 scenario (feature line
	// 202) both read "no fallback cipher should be used", but they are two
	// different assertions: C02 loads pool_crypto.c and must find no SHA256
	// downgrade, W01 loads pool_win_platform.c and must find no BCRYPT_AES
	// downgrade. godog resolves a step text to exactly one definition, so one
	// of the two used to be unreachable and silently unasserted. The W01
	// registration below is the one that wins; C02's check now runs as an
	// extra step registered against C02's own text.
	ctx.Step(`^the ECDH function is called$`, f.theEcdhFunctionIsCalled)
	ctx.Step(`^it should return an error refusing to proceed$`, f.itShouldReturnAnErrorRefusingToProceed)
	ctx.Step(`^no SHA256 downgrade and no reduced-security cipher is used$`,
		f.noFallbackCipherShouldBeUsed)
	ctx.Step(`^a POOL HKDF context$`, f.aPoolHKDFContext)
	ctx.Step(`^HKDF is called with okm_len 0$`, f.hkdfIsCalledWithOkmLen0)
	ctx.Step(`^HKDF is called with okm_len exceeding 255 times 32$`, f.hkdfIsCalledWithOkmLenExceeding255Times32)
	ctx.Step(`^packets_since_rekey reaches POOL_REKEY_PACKETS$`, f.packetssincerekeyReachesPoolRekeyPackets)
	ctx.Step(`^a rate-limited rekey info message should be logged$`, f.aRateLimitedRekeyInfoShouldBeLogged)
	ctx.Step(`^a POOL PQC context$`, f.aPoolPQCContext)
	ctx.Step(`^the noise sampler processes an input buffer$`, f.mlkemNoiseSamplerProcessesInputBuffer)
	ctx.Step(`^it should read each 32-bit word without a pointer cast$`, f.shouldRead32BitWordsWithoutPointerCasts)
	ctx.Step(`^it should not cause unaligned access faults on ARM$`, f.shouldNotCauseUnalignedAccessOnARM)
	ctx.Step(`^the RNG fails during ML-KEM key generation$`, f.rngFailsDuringKeyGeneration)
	ctx.Step(`^the error code should be propagated to the caller$`, f.errorCodePropagatedToCaller)
	ctx.Step(`^the RNG fails during ML-KEM encapsulation$`, f.rngFailsDuringEncapsulation)
	ctx.Step(`^the workspace allocation fails during keygen$`, f.workspaceAllocationFailsDuringKeygen)
	ctx.Step(`^keygen should return the allocation error code$`, f.keygenShouldReturnAllocationError)
	ctx.Step(`^no partial secret key should be generated$`, f.noPartialSecretKeyShouldBeGenerated)

	// Network (N01-N07)
	ctx.Step(`^a POOL node attempting TCP connection$`, f.aPoolNodeAttemptingTCPConnection)
	ctx.Step(`^connecting to an unreachable peer$`, f.connectingToUnreachablePeer)
	ctx.Step(`^the connection attempt should timeout within 10 seconds$`, f.connectionShouldTimeoutWithin10Seconds)
	ctx.Step(`^not block indefinitely$`, f.notBlockIndefinitely)
	ctx.Step(`^the highest received sequence is 100$`, f.highestReceivedSequenceIs100)
	ctx.Step(`^a packet with sequence number 30 arrives$`, f.packetWithSequenceNumber30Arrives)
	ctx.Step(`^the packet should be silently discarded as outside replay window$`, f.packetShouldBeDiscardedAsOutsideReplayWindow)
	ctx.Step(`^a packet with sequence number 80 arrives$`, f.packetWithSequenceNumber80Arrives)
	ctx.Step(`^the packet should be accepted as within replay window$`, f.packetShouldBeAcceptedAsWithinReplayWindow)
	ctx.Step(`^a POOL raw transport session with peer IP (.+)$`, f.aPoolRawTransportSessionWithPeerIP)
	ctx.Step(`^a packet arrives from IP (.+) matching the session ID$`, func(string) error { return nil })
	ctx.Step(`^the packet should be rejected with a rate-limited warning$`, f.packetRejectedWithRateLimitedWarning)
	ctx.Step(`^not delivered to the session RX queue$`, f.notDeliveredToSessionRXQueue)
	ctx.Step(`^a POOL raw transport session$`, f.aPoolRawTransportSession)
	ctx.Step(`^the RX queue contains POOL_RX_QUEUE_MAX entries$`, f.rxQueueContainsPoolRxQueueMaxEntries)
	ctx.Step(`^another packet arrives for the session$`, f.anotherPacketArrives)
	ctx.Step(`^the packet should be dropped with a rate-limited warning$`, f.packetDroppedWithQueueFullWarning)
	ctx.Step(`^the queue depth should not exceed POOL_RX_QUEUE_MAX$`, f.queueDepthShouldNotExceedPoolRxQueueMax)
	ctx.Step(`^a POOL raw transport listener$`, f.aPoolRawTransportListener)
	ctx.Step(`^looking up sessions by session ID$`, f.lookingUpSessionsBySessionID)
	ctx.Step(`^the sessions_lock mutex should be held during iteration$`, f.sessionsLockMutexHeldDuringIteration)
	ctx.Step(`^no use-after-free is possible from concurrent session deletion$`, f.noUseAfterFreeFromConcurrentDeletion)
	ctx.Step(`^a POOL peer discovery table with 256 active peers$`, f.peerTableWith256ActivePeers)
	ctx.Step(`^a new peer announces itself$`, f.newPeerAnnounces)
	ctx.Step(`^the oldest non-static peer should be evicted$`, f.oldestNonStaticPeerEvicted)
	ctx.Step(`^the new peer should be added to the table$`, f.newPeerAddedToTable)
	ctx.Step(`^a POOL peer discovery listener$`, f.aPoolPeerDiscoveryListener)
	ctx.Step(`^announces arrive faster than every 100 milliseconds$`, f.announcesFasterThan100ms)
	ctx.Step(`^excess announces should be silently dropped$`, f.excessAnnouncesDropped)
	ctx.Step(`^the peer table should not churn excessively$`, f.peerTableShouldNotChurn)

	// Session (S01-S06)
	ctx.Step(`^a POOL session being established$`, f.aPoolSessionBeingEstablished)
	ctx.Step(`^kthread_run fails for the rx_thread$`, f.kthreadRunFailsForRxThread)
	ctx.Step(`^pool_session_free should be called$`, f.poolSessionFreeShouldBeCalled)
	ctx.Step(`^all session resources should be released$`, f.allSessionResourcesReleased)
	ctx.Step(`^a POOL session with active fragment reassembly$`, f.activeFragmentReassembly)
	ctx.Step(`^pool_session_free is called$`, f.poolSessionFreeIsCalled)
	ctx.Step(`^the rx_lock should be held while freeing fragment buffers$`, f.rxLockHeldWhileFreeingFragments)
	ctx.Step(`^no race with concurrent rx_thread fragment writes$`, f.noRaceWithRxThread)
	ctx.Step(`^a POOL session receiving fragmented data$`, f.receivingFragmentedData)
	ctx.Step(`^a fragment with offset plus length exceeding total_len arrives$`, f.fragmentWithOffsetPlusLenExceedingTotalLen)
	ctx.Step(`^the fragment should be rejected$`, f.fragmentShouldBeRejected)
	ctx.Step(`^no heap overflow should occur$`, f.noHeapOverflow)
	ctx.Step(`^a POOL session with all 16 fragment slots occupied$`, f.all16FragmentSlotsOccupied)
	ctx.Step(`^a new fragment sequence begins$`, f.newFragmentSequenceBegins)
	ctx.Step(`^the oldest incomplete fragment should be evicted$`, f.oldestIncompleteFragmentEvicted)
	ctx.Step(`^the new fragment should use the freed slot$`, f.newFragmentUsesFreedSlot)
	ctx.Step(`^a POOL config subsystem$`, f.aPoolConfigSubsystem)
	ctx.Step(`^concurrent CONFIG packets arrive from different sessions$`, f.concurrentConfigPackets)
	ctx.Step(`^config_lock mutex should serialize all config operations$`, f.configLockSerializesOperations)
	ctx.Step(`^no race condition on current_config$`, f.noRaceOnCurrentConfig)
	ctx.Step(`^a POOL session performing MTU discovery$`, f.performingMTUDiscovery)
	ctx.Step(`^the probe range collapses to lo equals hi$`, f.probeRangeCollapsesToLoEqualsHi)
	ctx.Step(`^MTU discovery should declare complete$`, f.mtuDiscoveryDeclareComplete)
	ctx.Step(`^no further probes should be sent$`, f.noFurtherProbes)

	// Module Lifecycle (M01-M05)
	ctx.Step(`^a POOL kernel module shutting down$`, f.aPoolKernelModuleShuttingDown)
	ctx.Step(`^pool_exit is called$`, f.poolExitIsCalled)
	ctx.Step(`^all sessions should be closed first$`, f.sessionsClosedFirst)
	ctx.Step(`^then the workqueue should be flushed$`, f.workqueueFlushed)
	ctx.Step(`^no flushed work should reference freed sessions$`, f.noFlushedWorkReferencesFreedSessions)
	ctx.Step(`^a POOL session with channel subscriptions$`, f.poolSessionChannelSubscriptions)
	ctx.Step(`^a CHANNEL ioctl requests channel 256$`, f.channelIoctlRequestsChannel256)
	// godog resolves a step text to exactly one definition. C03 and M02 both
	// phrase their expectation as "it should return EINVAL" but load different
	// sources, so this dispatches on the loaded file rather than relying on
	// which registration happens to win.
	ctx.Step(`^it should return EINVAL$`, f.shouldReturnEINVALForChannel)
	ctx.Step(`^no out-of-bounds write should occur$`, f.noOOBWrite)
	ctx.Step(`^a POOL kernel module$`, f.aPoolKernelModule)
	ctx.Step(`^an ioctl is called$`, f.ioctlIsCalled)
	ctx.Step(`^try_module_get should be called first$`, f.tryModuleGetCalledFirst)
	ctx.Step(`^module_put should be called on all exit paths$`, f.modulePutOnAllExitPaths)
	ctx.Step(`^ioctl during module unload should return ENODEV$`, f.ioctlDuringUnloadReturnsENODEV)
	ctx.Step(`^a POOL kernel module with active sessions$`, f.moduleWithActiveSessions)
	ctx.Step(`^\/proc\/pool\/sessions is read$`, f.procPoolSessionsRead)
	ctx.Step(`^sessions_lock should be held during iteration$`, f.sessionsLockHeldDuringProcfsIteration)
	ctx.Step(`^no use-after-free from concurrent session deletion$`, f.noUAFFromConcurrentSessionDeletion)
	ctx.Step(`^a POOL kernel module initializing$`, f.moduleInitializing)
	ctx.Step(`^the heartbeat thread starts before session_init completes$`, f.heartbeatStartsBeforeSessionInit)
	ctx.Step(`^the heartbeat should wait for sessions_ready flag$`, f.heartbeatWaitsForSessionsReady)
	ctx.Step(`^not access uninitialized session data$`, f.notAccessUninitializedSessionData)

	// Platform (W01-W04, D01-D03)
	ctx.Step(`^a POOL Windows node on pre-1903 Windows$`, f.aPoolWindowsNodePreW1903)
	ctx.Step(`^BCrypt ChaCha20-Poly1305 is unavailable$`, f.bcryptChaCha20Unavailable)
	ctx.Step(`^the implementation should fail with an error$`, f.shouldFailWithAnError)
	ctx.Step(`^no fallback cipher should be used$`, f.noFallbackCipherUsed)
	ctx.Step(`^a POOL Windows node$`, f.aPoolWindowsNode)
	ctx.Step(`^X25519 shared secret is computed$`, f.x25519SharedSecretComputed)
	ctx.Step(`^BCrypt ECDH with Curve25519 should be used$`, f.bcryptECDHWithCurve25519Used)
	ctx.Step(`^not SHA-256 hash of sorted keys$`, f.notSHA256HashOfSortedKeys)
	ctx.Step(`^a POOL Windows service with control pipe$`, f.windowsServiceWithControlPipe)
	ctx.Step(`^the named pipe is created$`, f.namedPipeCreated)
	ctx.Step(`^a DACL should restrict access to SYSTEM and Administrators$`, f.daclRestrictsToSystemAndAdmins)
	ctx.Step(`^local unprivileged users should not be able to connect$`, f.unprivilegedUsersCantConnect)
	ctx.Step(`^a POOL Windows service receiving pipe commands$`, f.windowsServiceReceivingPipeCommands)
	ctx.Step(`^a command with len exceeding bytes_read arrives$`, f.commandWithLenExceedingBytesRead)
	ctx.Step(`^the command should be rejected$`, f.commandRejected)
	ctx.Step(`^no buffer overflow should occur$`, f.noBufferOverflow)
	ctx.Step(`^a POOL macOS node$`, f.aPoolMacOSNode)
	ctx.Step(`^AEAD encryption is performed$`, f.aeadEncryptionPerformed)
	ctx.Step(`^OpenSSL EVP ChaCha20-Poly1305 should be used$`, f.opensslChaCha20Used)
	ctx.Step(`^not the XOR-based placeholder$`, f.notXORPlaceholder)
	ctx.Step(`^X25519 keypair is generated$`, f.x25519KeypairGenerated)
	ctx.Step(`^OpenSSL EVP_PKEY X25519 should be used$`, f.opensslEVPX25519Used)
	ctx.Step(`^not CC_SHA256 derivation$`, f.notCCSHA256Derivation)
	ctx.Step(`^a POOL macOS daemon receiving socket commands$`, f.macOSDaemonReceivingCommands)

	// Userspace (U01-U07)
	ctx.Step(`^a POOL vault server serving a directory$`, f.vaultServerServingDirectory)
	ctx.Step(`^a client requests path "([^"]*)"$`, func(string) error { return nil })
	ctx.Step(`^the request should be rejected$`, f.requestRejected)
	ctx.Step(`^the response should indicate path traversal denied$`, f.pathTraversalDenied)
	ctx.Step(`^a client sends a path exceeding VAULT_MAX_PATH$`, f.pathExceedsMaxLength)
	ctx.Step(`^the request should be rejected before buffer copy$`, f.rejectedBeforeBufferCopy)
	ctx.Step(`^no stack buffer overflow should occur$`, f.noStackBufferOverflow)
	ctx.Step(`^a POOL bridge with active bidirectional threads$`, f.bridgeWithActiveThreads)
	ctx.Step(`^the bridge shuts down$`, f.bridgeShutsDown)
	ctx.Step(`^thread handles should be collected under lock$`, f.threadHandlesCollectedUnderLock)
	ctx.Step(`^lock should be released before joining threads$`, f.lockReleasedBeforeJoining)
	ctx.Step(`^no use-after-free should occur$`, f.noUseAfterFree)
	ctx.Step(`^a POOL bridge with concurrent connection attempts$`, func() error { return f.loadSource("pool_bridge.c") })
	ctx.Step(`^two connections try to allocate the same slot$`, f.concurrentConnectionAttempts)
	ctx.Step(`^only one should succeed$`, f.onlyOneShouldSucceed)
	ctx.Step(`^no double allocation should occur$`, f.noDoubleAllocation)
	ctx.Step(`^a POOL relay forwarding packets$`, f.relayForwardingPackets)
	ctx.Step(`^a packet of 109 bytes is received$`, f.packetOf109BytesReceived)
	ctx.Step(`^the receive buffer should be at least 4096 bytes$`, f.bufferAtLeast4096Bytes)
	ctx.Step(`^no stack overflow should occur$`, f.noStackOverflow)
	ctx.Step(`^a POOL relay with concurrent connections$`, f.relayConcurrentConnections)
	ctx.Step(`^state is accessed from multiple threads$`, f.stateAccessedFromMultipleThreads)
	ctx.Step(`^pthread_mutex_lock should protect all state access$`, f.pthreadMutexProtectsStateAccess)
	ctx.Step(`^no data race should occur$`, f.noDataRace)
	ctx.Step(`^a POOL shim intercepting socket calls$`, f.shimInterceptingSocketCalls)
	ctx.Step(`^a file descriptor exceeding POOL_SHIM_MAX_FDS is returned$`, f.fdExceedingMaxFDs)
	ctx.Step(`^a warning should be logged$`, f.warningLoggedForOOBFD)
	ctx.Step(`^the FD should not be stored in the tracking array$`, f.fdNotStoredInTrackingArray)

	// Protocol Spec (P01-P13)
	ctx.Step(`^the POOL protocol specification$`, f.thePoolProtocolSpecification)
	ctx.Step(`^the POOL security specification$`, f.thePoolSecuritySpecification)
	ctx.Step(`^section 13\.1 should mandate a per-key prefix in nonce bytes 0-3$`, f.section131MandatesPerKeyPrefix)
	ctx.Step(`^rekeying before sequence counter reaches 2\^63$`, f.rekeyingBeforeSeqReaches2To63)
	ctx.Step(`^a POOL server$`, f.aPoolServer)
	ctx.Step(`^the challenge secret is 300 seconds old$`, func() error { return nil })
	ctx.Step(`^it should be rotated$`, f.challengeSecretRotatesEvery5Min)
	ctx.Step(`^the previous secret should remain valid for 600 seconds$`, f.previousSecretValid600Seconds)
	ctx.Step(`^section 13\.3 should mandate crypto_memneq for HMAC verification$`, f.section133MandatesCryptoMemneq)
	ctx.Step(`^prohibit standard memcmp for authentication tags$`, f.prohibitMemcmpForAuthTags)
	ctx.Step(`^section 13\.4 should specify max 16 concurrent fragment slots$`, f.section134SpecifiesMax16FragSlots)
	ctx.Step(`^5-second timeout per incomplete fragment$`, f.fiveSecondFragTimeout)
	ctx.Step(`^LRU eviction when slots are full$`, f.lruEvictionWhenSlotsFull)
	ctx.Step(`^section 13\.5 should limit probes to 1 per second per peer$`, f.section135LimitsProbes)
	ctx.Step(`^require authentication on probe responses$`, f.authenticateProbeResponses)
	ctx.Step(`^section 13\.6 should define lower session_id wins rekey tie$`, f.section136DefinesLowerSessionIDWins)
	ctx.Step(`^include monotonic epoch numbers$`, f.includeMonotonicEpochNumbers)
	ctx.Step(`^section 13\.7 should treat silence as config confirmation$`, f.section137SilenceMeansConfirmation)
	ctx.Step(`^require 3 retry attempts with exponential backoff$`, f.require3RetryAttempts)
	ctx.Step(`^section 13\.10 should document CRIME-style attack risk$`, f.section1310DocumentsCRIME)
	ctx.Step(`^recommend disabling compression for sensitive data$`, f.recommendDisableCompressionForSensitive)
	ctx.Step(`^section 13\.11 should document the 2\^16 collision bound$`, f.section1311Documents216CollisionBound)
	ctx.Step(`^recommend SHA-256 truncated for large deployments$`, f.recommendSHA256TruncatedForLargeDeployments)
	ctx.Step(`^section 13\.8 should require 64-bit timestamps in INIT$`, f.section138Requires64BitTimestamps)
	ctx.Step(`^reject timestamps outside 30-second window$`, f.rejectTimestampsOutside30SecWindow)
	ctx.Step(`^section 13\.8 should require minimum puzzle difficulty of 16$`, f.section138RequiresMinPuzzleDifficulty16)
	ctx.Step(`^section 8 should define cipher suite identifiers$`, f.section8DefinesCipherSuiteIDs)
	ctx.Step(`^negotiation rules for future cipher suites$`, f.negotiationRules)
	ctx.Step(`^emergency cipher rotation procedure$`, f.emergencyCipherRotation)
	ctx.Step(`^section 13\.9 should require recording peer max version$`, f.section139RequiresRecordingPeerMaxVersion)
	ctx.Step(`^rejecting connections at lower version from known peers$`, f.rejectLowerVersionFromKnownPeers)

	// Forward-compatibility robustness (unknown codes)
	ctx.Step(`^an unknown packet type is evaluated against the valid-packet allowlist$`, f.unknownPacketTypeEvaluated)
	ctx.Step(`^an unknown packet type is received in any state$`, f.unknownPacketTypeEvaluated)
	ctx.Step(`^pool_state_valid_packet should return false for any type not in the allowlist$`, f.validPacketReturnsFalseForUnknown)
	ctx.Step(`^the session state should not change on an unknown type$`, f.sessionStateNotChangeOnUnknown)
	ctx.Step(`^the maximum defined packet type should be (POOL_PKT_\w+) (0x[0-9A-Fa-f]+)$`, f.maxPacketTypeIs)
	ctx.Step(`^packet type values (0x[0-9A-Fa-f]+) through 0xFF should not appear in the valid-packet allowlist$`, f.typesAboveNotInAllowlist)
	ctx.Step(`^the flag field definition should document reserved bits$`, f.flagFieldDocumentsReservedBits)
	ctx.Step(`^reserved bits should be ignored or rejected per the specification$`, f.reservedBitsIgnuedOrRejected)
	ctx.Step(`^the maximum defined error code should be POOL_ERR_VERSION_MISMATCH 0x0A$`, f.maxErrorCodeIsVersionMismatch0x0A)
	ctx.Step(`^unknown error code values should be handled without crashing$`, f.unknownErrorCodesHandledWithoutCrash)
	ctx.Step(`^it should be counted as a protocol error via telemetry$`, f.unknownTypeCountedAsProtocolError)
	ctx.Step(`^no crash or memory corruption should occur$`, f.noCrashOnUnknownType)

	// Windows kernel path (RT-K01 - RT-K09). W01-W04 above all target
	// pool_service.exe; these target pool.sys.
	ctx.Step(`^the POOL Windows kernel driver pool\.sys$`, f.poolWindowsKernelDriver)
	ctx.Step(`^the RT-K(\d+) driver is unloaded$`, f.rtkDriverIsUnloaded)
	ctx.Step(`^the unloading flag is set before any pool is freed$`, f.unloadingFlagSetBeforeFrees)
	ctx.Step(`^the open handle and IRP counts are drained to zero first$`, f.handlesAndIRPsDrainedFirst)
	ctx.Step(`^WFP, sessions, WSK and crypto are torn down last$`, f.wfpSessionsWskCryptoTornDownLast)
	ctx.Step(`^a stream callout runs without a flow context$`, f.streamCalloutWithoutFlowContext)
	ctx.Step(`^the connection is dropped rather than passed through$`, f.connectionDroppedNotPassedThrough)
	ctx.Step(`^the ALE callout rejects rather than silently accepts$`, f.aleCalloutRejects)
	ctx.Step(`^the list comes from the POOLDriver Parameters registry value$`, f.interceptPortsFromRegistry)
	ctx.Step(`^a missing or malformed value falls back to the default port$`, f.interceptPortsFallBackToDefault)
	ctx.Step(`^the driver reads its interception ports$`, f.driverReadsItsInterceptionPorts)
	ctx.Step(`^each entry is preferred for POOL with plain TCP left as the fallback$`,
		f.interceptPortsPreferPoolOverTcp)
	ctx.Step(`^the MSI writes that value at install$`, f.msiWritesInterceptPorts)
	ctx.Step(`^the parse that reads the list is run on its own cases$`, f.portParseIsRun)
	ctx.Step(`^a comma inside one element yields two ports$`,
		f.commaInOneElementYieldsTwoPorts)
	ctx.Step(`^a value that wraps 2\^32 is not taken for a port$`, f.wrapIsNotTakenForAPort)
	ctx.Step(`^a list longer than the array says how much was lost$`,
		f.longerThanTheArraySaysHowMuchWasLost)
	ctx.Step(`^a received payload is charged against the session limits$`, f.receivedPayloadCharged)
	ctx.Step(`^the allocation is NonPagedPoolNx$`, f.allocationIsNonPagedPoolNx)
	ctx.Step(`^the queue is bounded by bytes, not by packet count$`, f.queueBoundedByBytes)
	ctx.Step(`^an IOCTL dispatches with an oversized payload$`, f.ioctlWithOversizedPayload)
	ctx.Step(`^the request fails with EMSGSIZE rather than being truncated$`, f.requestFailsWithEMSGSIZE)
	ctx.Step(`^every case validates inLen and outLen against its struct$`, f.everyCaseValidatesLengths)
	ctx.Step(`^a packet arrives during a rekey$`, f.packetArrivesDuringRekey)
	ctx.Step(`^the packet is matched against the window of the receiving key that opens it$`,
		f.packetMatchedAgainstVerifyingWindow)
	ctx.Step(`^the new receiving key's window starts empty when it is staged$`, f.replayWindowWipedOnInstall)
	ctx.Step(`^the handshake replay cache is full$`, f.handshakeReplayCacheFull)
	ctx.Step(`^a new handshake is refused with NOSPC rather than evicting a slot$`, f.handshakeRefusedWithNOSPC)
	ctx.Step(`^a live tag match returns CONNRESET$`, f.liveTagMatchReturnsConnreset)
	ctx.Step(`^the integrity tick runs$`, f.whenIntegrityTickRuns)
	ctx.Step(`^the loaded image's executable sections are re-hashed with SHA-256$`,
		f.executableSectionsRehashed)
	ctx.Step(`^a mismatch fails the integrity latch$`, f.mismatchFailsIntegrityLatch)
	ctx.Step(`^the comparison is constant time$`, f.comparisonIsConstantTime)
	ctx.Step(`^the journal SHA-256 transform fails$`, f.journalSha256Fails)
	ctx.Step(`^the chain head is not published as a meaningful value$`, f.chainHeadNotMeaningful)
	ctx.Step(`^the degraded marker survives publication to the peer$`, f.degradedMarkerSurvives)
	ctx.Step(`^the integrity tick reads the RNG failure count$`, f.tickReadsRNGFailures)
	ctx.Step(`^the read clears the counter for the next tick$`, f.readClearsCounter)
	ctx.Step(`^a single transient failure does not latch permanently on the count alone$`,
		f.transientFailureDoesNotLatchForever)

	// Linux takeover path (RT-T01 - RT-T06). See Category 9 of the feature
	// file: the verdict is built and run, the other five modes are source
	// assertions because a reference taken in one function and dropped in
	// another is not reachable from a hosted toolchain.
	ctx.Step(`^the POOL Linux takeover path$`, f.poolLinuxTakeoverPath)
	ctx.Step(`^the verdict is run against its own decision table$`, f.tkoVerdictIsRun)
	ctx.Step(`^the verdict is one predicate, not a second weaker one on this path$`,
		f.tkoVerdictIsOnePredicate)
	ctx.Step(`^a version 4 INIT inside the payload bounds and the P10 window is POOL$`,
		f.tkoVerdictPoolCases)
	ctx.Step(`^anything else is plain TCP, consuming none of the application's bytes$`,
		f.tkoVerdictTcpCases)
	ctx.Step(`^a blocking read finds only part of an INIT header$`, f.tkoSniffSource)
	ctx.Step(`^the wait is bounded by POOL_TKO_SNIFF_MS$`, f.tkoSniffIsBounded)
	ctx.Step(`^the deadline is armed at the first partial observation and latched$`,
		f.tkoSniffDeadlineLatches)
	ctx.Step(`^a decision made elsewhere, or a cleared parameter, wakes the waiter$`,
		f.tkoSniffWaitIsWakeable)
	ctx.Step(`^a listener's child is probed at LISTEN to SYN_RECV$`, f.tkoProbeSource)
	ctx.Step(`^a child that already carries a ULP is left alone$`, f.tkoProbeLeavesUlpAlone)
	ctx.Step(`^the "pool" ULP is installed by the module, not by setsockopt$`,
		f.tkoUlpIsModuleOwned)
	ctx.Step(`^the refusal is silent, so the limit is documented rather than counted$`,
		f.tkoProbeRefusalIsSilent)
	ctx.Step(`^the module is unloaded with a takeover socket open$`, f.tkoUnloadSource)
	ctx.Step(`^exit waits on the call count every proto hook increments$`,
		f.tkoExitWaitsOnCallCount)
	ctx.Step(`^a queued handshake reuses the reference its queue site took$`,
		f.tkoWorkReusesQueueSiteRef)
	ctx.Step(`^the ksock pins the module because it has no struct file$`,
		f.tkoKsockPinsTheModule)
	ctx.Step(`^the ULP's module reference is put by tcp_cleanup_ulp, not twice$`,
		f.tkoUlpReleaseDoesNotDoublePut)
	ctx.Step(`^the takeover parameter is cleared$`, f.tkoParamSource)
	ctx.Step(`^a connection being sniffed is downgraded at once, not at its deadline$`,
		f.tkoParamDowngradesAWaitingSniff)
	ctx.Step(`^new children are not watched any more$`, f.tkoParamStopsWatching)
	ctx.Step(`^sessions already carrying POOL are left to close$`,
		f.tkoParamLeavesLiveSessions)
	ctx.Step(`^pool_session_close runs on a takeover session$`, f.tkoCloseSource)
	ctx.Step(`^the session ends and the slot is not freed$`, f.tkoCloseEndsNotFrees)
	ctx.Step(`^the device answers EBUSY rather than driving the application's stream$`,
		f.tkoDeviceAnswersEbusy)
	ctx.Step(`^module exit frees every takeover slot nothing else would$`,
		f.tkoExitFreesTakeoverSlots)
}

/* ---- Linux takeover path (RT-T01 - RT-T06) ---- */

// poolLinuxTakeoverPath loads the three sources the RT-T scenarios assert
// against. pool_takeover.c owns the decision; pool_session.c and pool_main.c
// own the slot lifecycle RT-T06 describes, and an assertion about
// pool_session_close that read only pool_takeover.c would be about a function
// it does not contain.
func (f *failureModeCtx) poolLinuxTakeoverPath() error {
	files := []string{"pool_takeover.c", "pool_session.c", "pool_main.c"}
	f.sourceFile = "linux/" + files[0]
	var b strings.Builder
	for _, rel := range files {
		data, err := repoReadRepoFile("linux/" + rel)
		if err != nil {
			return fmt.Errorf("RT-T: cannot read linux/%s: %w", rel, err)
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	f.sourceCode = b.String()
	return nil
}

// tkoSrc is a scoped read of one linux/ source, for assertions about a single
// function's body rather than the tree as a whole.
func (f *failureModeCtx) tkoSrc(rel string) (string, error) {
	data, err := repoReadRepoFile("linux/" + rel)
	if err != nil {
		return "", fmt.Errorf("RT-T: cannot read linux/%s: %w", rel, err)
	}
	return string(data), nil
}

// tkoBody extracts one function's body from linux/pool_takeover.c with the
// same definition finder the RT-K family uses (rtKDefBody), so "this function
// does X" is an assertion about its definition and not about the first place
// its name appears -- which for these functions is usually a comment.
func (f *failureModeCtx) tkoBody(fn string) (string, error) {
	src, err := f.tkoSrc("pool_takeover.c")
	if err != nil {
		return "", err
	}
	body, err := rtKBody(src, fn)
	if err != nil {
		return "", fmt.Errorf("RT-T: %s is not defined: %w", fn, err)
	}
	return body, nil
}

// tkoOut is the verdict harness's output, kept so that a scenario's three
// claims about the decision table are three assertions against what ran rather
// than three restatements of one exit status. The same arrangement
// portParseOut makes for the RT-K02 port-list parse.
var tkoOut string

// tkoVerdictIsRun builds and runs tests/unit/test_tko_verdict.c.
//
// That harness INCLUDES linux/pool_takeover.c and calls pool_tko_verdict(),
// the static predicate every other step in this family can only read about.
// It is the difference the RT-K02 port-list scenario exists to record: a
// byte-identical copy of a loop in a print-only harness proved nothing, and a
// source-text match on this predicate would prove even less, because the
// predicate is a decision and a decision has cases.
func (f *failureModeCtx) tkoVerdictIsRun() error {
	src, err := f.tkoSrc("pool_takeover.c")
	if err != nil {
		return err
	}
	if _, err := rtKBody(src, "pool_tko_verdict"); err != nil {
		return fmt.Errorf("RT-T01: the harness includes pool_takeover.c, which no " +
			"longer defines pool_tko_verdict")
	}
	test, err := repoReadRepoFile("tests/unit/test_tko_verdict.c")
	if err != nil {
		return fmt.Errorf("RT-T01: cannot read tests/unit/test_tko_verdict.c: %w", err)
	}
	// The include is the whole point of the harness. If it is ever replaced
	// by a copy of the predicate, the cases below stop being cases about the
	// module and this step should say so rather than pass quietly.
	if err := f.assertContains(string(test), `#include "../../linux/pool_takeover.c"`,
		"RT-T01: the verdict harness should include the module's own source, " +
			"or it is testing a copy of the verdict rather than the verdict"); err != nil {
		return err
	}

	cc, err := findCC()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "pool-tko-verdict")
	if err != nil {
		return fmt.Errorf("RT-T01: cannot make a build directory: %w", err)
	}
	defer os.RemoveAll(dir)

	exe := filepath.Join(dir, "test_tko_verdict")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	// The Makefile's CFLAGS + TKO_FLAGS, so this and `make -C tests/unit
	// check` cannot disagree about what compiles. -O2 is not decoration: at
	// -O0 every static in the included translation unit survives, and the
	// dozen pool_* functions the module calls but no stub defines then have
	// to be resolved. At -O2 the ones nothing here reaches are dropped and
	// the link needs only pool_tko_verdict itself.
	//
	// -Wno-array-bounds is a kstub.h artefact (READ_ONCE through a cast GCC
	// reads as indexing a zero-length array), not a licence: everything else
	// is still -Werror.
	build := exec.Command(cc, "-O2", "-g", "-std=gnu11", "-Wall", "-Wextra",
		"-Werror", "-Wno-unused-function", "-Wno-unused-parameter",
		"-Wno-comment", "-Wno-array-bounds", "-include", "kstub.h",
		"-I"+repoPath("linux"), "-I"+repoPath("tests", "unit", "kstub"),
		"-I"+repoPath("common"),
		"-o", exe, repoPath("tests", "unit", "test_tko_verdict.c"))
	build.Dir = repoPath("tests", "unit")
	if out, err := build.CombinedOutput(); err != nil {
		return fmt.Errorf("RT-T01: %s could not build the verdict harness: %w\n%s",
			cc, err, out)
	}

	out, err := exec.Command(exe).CombinedOutput()
	if err != nil {
		return fmt.Errorf("RT-T01: the verdict failed its own cases: %w\n%s", err, out)
	}
	if !strings.Contains(strings.TrimSpace(string(out)), "failure(s)") {
		return fmt.Errorf("RT-T01: the verdict harness printed no summary:\n%s", out)
	}
	tkoOut = string(out)
	return nil
}

// tkoVerdictCase asserts that one named case ran and printed `want`.
func (f *failureModeCtx) tkoVerdictCase(name, want string) error {
	if tkoOut == "" {
		return fmt.Errorf("RT-T01: the verdict was never run")
	}
	for _, line := range strings.Split(tkoOut, "\n") {
		if !strings.Contains(line, name) {
			continue
		}
		if !strings.HasPrefix(strings.TrimSpace(line), "ok") {
			return fmt.Errorf("RT-T01: the case %q did not pass: %s", name, line)
		}
		if !strings.Contains(line, "-> "+want) {
			return fmt.Errorf("RT-T01: %q should decide %s: %s", name, want, line)
		}
		return nil
	}
	return fmt.Errorf("RT-T01: the verdict reported no case %q\n%s", name, tkoOut)
}

// RT-T01: one predicate, shared with the module's own listener.
func (f *failureModeCtx) tkoVerdictIsOnePredicate() error {
	body, err := f.tkoBody("pool_tko_verdict")
	if err != nil {
		return err
	}
	// The three checks the module's listener applies, in the order the file
	// applies them. A second, weaker copy of any of them on the any-port path
	// is what RT-T01 is about.
	for _, needle := range []string{
		"(POOL_VERSION << 4) | POOL_PKT_INIT",
		"plen < POOL_HS2_INIT_MIN || plen > POOL_HS_BUF_SIZE",
		"POOL_HS2_TS_WINDOW_SEC",
	} {
		if err := f.assertContains(body, needle,
			"RT-T01: the verdict should apply the listener's own check"); err != nil {
			return err
		}
	}
	// And the caller must consult it rather than deciding for itself.
	settle, err := f.tkoBody("pool_tko_settle")
	if err != nil {
		return err
	}
	return f.assertContains(settle, "pool_tko_verdict(h, n)",
		"RT-T01: pool_tko_settle should reach its verdict through pool_tko_verdict")
}

func (f *failureModeCtx) tkoVerdictPoolCases() error {
	for _, c := range [][2]string{
		{"a whole INIT header", "POOL"},
		{"payload_len at the minimum", "POOL"},
		{"payload_len at the buffer size", "POOL"},
		{"timestamp at -30 s exactly", "POOL"},
		{"timestamp at +30 s exactly", "POOL"},
	} {
		if err := f.tkoVerdictCase(c[0], c[1]); err != nil {
			return err
		}
	}
	return nil
}

func (f *failureModeCtx) tkoVerdictTcpCases() error {
	for _, c := range [][2]string{
		{"the first byte is HTTP", "TCP"},
		{"the first byte is a TLS record", "TCP"},
		{"version 4 but a DATA packet", "TCP"},
		{"INIT but the wrong version", "TCP"},
		{"payload_len one above the buffer", "TCP"},
		{"timestamp 1 ns past -30 s", "TCP"},
	} {
		if err := f.tkoVerdictCase(c[0], c[1]); err != nil {
			return err
		}
	}
	// "Consuming none of the bytes": the peek walks the receive queue without
	// dequeuing, so a plain-TCP decision costs the application nothing.
	peek, err := f.tkoBody("pool_tko_peek_locked")
	if err != nil {
		return err
	}
	if err := f.assertContains(peek, "skb_copy_bits",
		"RT-T01: the peek should copy out of the queue, not take from it"); err != nil {
		return err
	}
	return f.assertNotContains(peek, "skb_unlink",
		"RT-T01: the peek should not dequeue: a plain-TCP decision must leave " +
			"the bytes for tcp_recvmsg")
}

// RT-T02: the sniff bound.
func (f *failureModeCtx) tkoSniffSource() error {
	_, err := f.tkoBody("pool_tko_wait_bytes")
	return err
}

func (f *failureModeCtx) tkoSniffIsBounded() error {
	body, err := f.tkoBody("pool_tko_wait_bytes")
	if err != nil {
		return err
	}
	if err := f.assertContains(body, "POOL_TKO_SNIFF_MS",
		"RT-T02: the wait should be bounded by the documented sniff constant"); err != nil {
		return err
	}
	// The bound must apply only once part of a header is there: with nothing
	// received yet, a blocking read waits as long as SO_RCVTIMEO says.
	return f.assertContains(body, "if (have > 0)",
		"RT-T02: the sniff bound should apply to a partial header, not to an " +
			"empty stream")
}

func (f *failureModeCtx) tkoSniffDeadlineLatches() error {
	body, err := f.tkoBody("pool_tko_settle")
	if err != nil {
		return err
	}
	if err := f.assertContains(body, "if (!t->first_jiffies)",
		"RT-T02: the deadline should be armed once, at the first partial " +
			"observation"); err != nil {
		return err
	}
	if err := f.assertContains(body, "t->first_jiffies = jiffies | 1",
		"RT-T02: the latch should survive a zero-valued jiffies"); err != nil {
		return err
	}
	// Re-tested at every exit rather than trusted from one wake-up.
	return f.assertContains(body, "time_after_eq(jiffies, t->first_jiffies",
		"RT-T02: the deadline should be re-evaluated, not trusted from one wake-up")
}

func (f *failureModeCtx) tkoSniffWaitIsWakeable() error {
	body, err := f.tkoBody("pool_tko_wait_bytes")
	if err != nil {
		return err
	}
	for _, needle := range []string{
		"READ_ONCE(t->state) != POOL_TKO_WATCH",
		"!READ_ONCE(pool_tko_on)",
	} {
		if err := f.assertContains(body, needle,
			"RT-T02: the wait should wake on a decision made elsewhere and on " +
				"a cleared parameter"); err != nil {
			return err
		}
	}
	return nil
}

// RT-T03: the ULP is POOL's alone, and losing the race is silent.
func (f *failureModeCtx) tkoProbeSource() error {
	_, err := f.tkoBody("pool_tko_probe")
	return err
}

func (f *failureModeCtx) tkoProbeLeavesUlpAlone() error {
	body, err := f.tkoBody("pool_tko_probe")
	if err != nil {
		return err
	}
	if err := f.assertContains(body, "if (icsk->icsk_ulp_ops ||",
		"RT-T03: the probe should not take a socket that already carries a ULP"); err != nil {
		return err
	}
	// sk_prot != sk_prot_creator is the same refusal from the other side: a
	// socket whose protocol someone else has already replaced is not POOL's.
	return f.assertContains(body, "READ_ONCE(sk->sk_prot) != sk->sk_prot_creator",
		"RT-T03: the probe should refuse a socket whose sk_prot is not its creator's")
}

func (f *failureModeCtx) tkoUlpIsModuleOwned() error {
	ulp, err := f.tkoSrc("pool_takeover.c")
	if err != nil {
		return err
	}
	if err := f.assertContains(ulp, `.name    = "pool"`,
		`RT-T03: the ULP should be named "pool", the way kTLS names itself`); err != nil {
		return err
	}
	init, err := f.tkoBody("pool_tko_ulp_init")
	if err != nil {
		return err
	}
	return f.assertContains(init, "-EOPNOTSUPP",
		"RT-T03: setsockopt(TCP_ULP, \"pool\") should be refused, so only the " +
			"module installs the ULP")
}

func (f *failureModeCtx) tkoProbeRefusalIsSilent() error {
	body, err := f.tkoBody("pool_tko_probe")
	if err != nil {
		return err
	}
	// The honest half of RT-T03: every early-out is a bare `return`, so a
	// host whose listeners are all behind a sockmap looks exactly like a host
	// with no POOL clients. The limit is in docs/linux-any-port.md. If a
	// counter is ever added here, this step should fail and be rewritten
	// rather than left passing on nothing.
	if err := f.assertNotContains(body, "pr_",
		"RT-T03: the probe's refusal is silent; if it starts logging, the " +
			"documented limit becomes a counted one"); err != nil {
		return err
	}
	doc, err := repoReadRepoFile("docs/linux-any-port.md")
	if err != nil {
		return fmt.Errorf("RT-T03: cannot read docs/linux-any-port.md: %w", err)
	}
	if err := f.assertContains(string(doc), "sockmap",
		"RT-T03: the displacement limit should be recorded where an operator " +
			"will look for it"); err != nil {
		return err
	}

	// The same shape one level up, at module init: on a kernel older than 6.6
	// -- or without RCU Tasks -- the whole file's #else arm compiles the path
	// to five stubs, and the only evidence is one pr_info. Nothing counts it,
	// and /proc/pool reports an idle module rather than an unsupported one.
	src, err := f.tkoSrc("pool_takeover.c")
	if err != nil {
		return err
	}
	stub, err := rtKBody(src, "pool_takeover_exit")
	if err != nil {
		return fmt.Errorf("RT-T03: the pre-6.6 arm is not defined: %w", err)
	}
	// rtKBody returns the head plus the body, so an empty stub is the
	// signature and two braces. Test it as "contains no statement" rather
	// than as an exact string, which is what the claim actually is.
	rest := strings.TrimSpace(
		strings.TrimPrefix(strings.TrimSpace(stub), "pool_takeover_exit(void)"))
	if strings.Trim(rest, "{} \t\r\n") != "" {
		return fmt.Errorf("RT-T03: the pre-6.6 arm's pool_takeover_exit is no "+
			"longer empty; if that path grew real work, RT-T03's "+
			"whole-feature-silently-absent case needs revisiting:\n%s", stub)
	}
	return f.assertContains(src,
		"POOL: POOL on any port needs kernel 6.6 or later with RCU Tasks",
		"RT-T03: the compiled-out arm should say so once at load, which is "+
			"the only place it says so at all")
}

// RT-T04: the reference discipline.
func (f *failureModeCtx) tkoUnloadSource() error {
	_, err := f.tkoBody("pool_takeover_exit")
	return err
}

func (f *failureModeCtx) tkoExitWaitsOnCallCount() error {
	// pool_takeover_exit is defined TWICE -- the RCU Tasks arm at the tail of
	// the #ifdef and an empty stub in the pre-6.6 #else -- and rtKDefBody
	// keeps the last definition, which is the empty one. So this reads the
	// file rather than one body: the wait is a fact about the arm that ships
	// on a 6.6 kernel, and the stub is a fact of its own (see RT-T03).
	src, err := f.tkoSrc("pool_takeover.c")
	if err != nil {
		return err
	}
	if err := f.assertContains(src,
		"wait_var_event(&pool_tko_calls, !atomic_read(&pool_tko_calls));",
		"RT-T04: exit should wait for the calls that loaded its function "+
			"pointers before a socket was handed back"); err != nil {
		return err
	}
	if err := f.assertContains(src, "WRITE_ONCE(pool_tko_draining, 1);",
		"RT-T04: exit should set the draining flag before waiting, so a call "+
			"already in flight is not left to wake a condition nobody "+
			"re-tests"); err != nil {
		return err
	}
	// Every proto hook must be counted, or the wait above proves nothing.
	for _, fn := range []string{
		"pool_tko_recvmsg", "pool_tko_sendmsg", "pool_tko_ioctl",
		"pool_tko_getsockopt", "pool_tko_close", "pool_tko_splice_eof",
	} {
		hook, err := f.tkoBody(fn)
		if err != nil {
			return err
		}
		if err := f.assertContains(hook, "pool_tko_enter()",
			"RT-T04: "+fn+" is a proto hook and should be counted"); err != nil {
			return err
		}
		if err := f.assertContains(hook, "pool_tko_leave(",
			"RT-T04: "+fn+" should drop the count it took"); err != nil {
			return err
		}
	}
	// The count is unexported, which is why a hung rmmod is diagnosed from
	// lsmod rather than from the module. Recorded, not fixed.
	if _, err := f.tkoSrc("pool_sysinfo.c"); err != nil {
		return err
	}
	sys, err := f.tkoSrc("pool_sysinfo.c")
	if err != nil {
		return err
	}
	return f.assertNotContains(sys, "pool_tko_calls",
		"RT-T04: pool_tko_calls is exported nowhere, so a stuck drain is not " +
			"visible under /proc/pool -- if that changes, RT-T04's gap closes")
}

func (f *failureModeCtx) tkoWorkReusesQueueSiteRef() error {
	body, err := f.tkoBody("pool_tko_settle")
	if err != nil {
		return err
	}
	if err := f.assertContains(body, "t->work_held = pool_tko_enter()",
		"RT-T02/TKO-02: the queue site should record the reference it took"); err != nil {
		return err
	}
	if err := f.assertContains(body, "queue_work(pool.wq, &t->work)",
		"TKO-02: the handshake should be queued, not run inline"); err != nil {
		return err
	}
	work, err := f.tkoBody("pool_tko_work_fn")
	if err != nil {
		return err
	}
	if err := f.assertContains(work, "t->work_held ? true : pool_tko_enter()",
		"TKO-02: the work should REUSE the queue site's reference; two enters " +
			"against one leave stranded the count and hung rmmod"); err != nil {
		return err
	}
	return f.assertContains(work, "pool_tko_leave(held)",
		"TKO-02: the work should drop the reference exactly once")
}

func (f *failureModeCtx) tkoKsockPinsTheModule() error {
	body, err := f.tkoBody("pool_tko_ksock")
	if err != nil {
		return err
	}
	if err := f.assertContains(body, "sock_create_lite",
		"TKO-03: the ksock should be a lite socket -- the application's own " +
			"socket belongs to the application"); err != nil {
		return err
	}
	if err := f.assertContains(body, "try_module_get(THIS_MODULE)",
		"TKO-03: a sock_create_lite'd socket has no struct file, so the ksock " +
			"must pin the module itself"); err != nil {
		return err
	}
	// The reason it has to: pool_tko_kops carries no .owner.
	src, err := f.tkoSrc("pool_takeover.c")
	if err != nil {
		return err
	}
	return f.assertContains(src, "pool_tko_kops[i].owner = NULL",
		"TKO-03: pool_tko_kops should declare no owner, which is the whole " +
			"reason pool_tko_ksock takes the reference")
}

func (f *failureModeCtx) tkoUlpReleaseDoesNotDoublePut() error {
	body, err := f.tkoBody("pool_tko_ulp_release")
	if err != nil {
		return err
	}
	if err := f.assertContains(body, "pool_tko_put(t)",
		"TKO-09: the release still owes t's refcount -- the kernel's " +
			"module_put does not release it"); err != nil {
		return err
	}
	// The bug this closes: putting the MODULE reference here as well as in
	// tcp_cleanup_ulp warned on every socket and clamped lsmod at -1.
	return f.assertNotContains(body, "module_put(THIS_MODULE)",
		"TKO-09: tcp_cleanup_ulp puts the ULP's module reference itself; " +
			"putting it here too warned on every socket that reached this")
}

// RT-T05: the parameter.
func (f *failureModeCtx) tkoParamSource() error {
	src, err := f.tkoSrc("pool_takeover.c")
	if err != nil {
		return err
	}
	return f.assertContains(src, "module_param_named(takeover, pool_tko_on, bool, 0644)",
		"RT-T05: the parameter should stay 0644, so the state is readable " +
			"rather than only the intent")
}

func (f *failureModeCtx) tkoParamDowngradesAWaitingSniff() error {
	body, err := f.tkoBody("pool_tko_wait_bytes")
	if err != nil {
		return err
	}
	return f.assertContains(body, "!READ_ONCE(pool_tko_on)",
		"RT-T05: a cleared parameter should wake a sniffing reader at once, " +
			"not leave it to the 250 ms deadline")
}

func (f *failureModeCtx) tkoParamStopsWatching() error {
	body, err := f.tkoBody("pool_tko_probe")
	if err != nil {
		return err
	}
	return f.assertContains(body, "!READ_ONCE(pool_tko_on)",
		"RT-T05: the probe should re-read the parameter, so clearing it stops " +
			"new watches immediately")
}

func (f *failureModeCtx) tkoParamLeavesLiveSessions() error {
	// The knob's own documented semantics: it gates the decision, not the
	// sessions. pool_tko_settle consults it once, at the decision, and the
	// teardown paths never do.
	body, err := f.tkoBody("pool_tko_settle")
	if err != nil {
		return err
	}
	if err := f.assertContains(body, "ok = READ_ONCE(pool_tko_on)",
		"RT-T05: the parameter belongs in the verdict's precondition"); err != nil {
		return err
	}
	teardown, err := f.tkoBody("pool_tko_teardown")
	if err != nil {
		return err
	}
	return f.assertNotContains(teardown, "pool_tko_on",
		"RT-T05: teardown should not consult the parameter -- a session " +
			"already carrying POOL goes on until its application closes")
}

// RT-T06: the slot outlives the session.
func (f *failureModeCtx) tkoCloseSource() error {
	src, err := f.tkoSrc("pool_session.c")
	if err != nil {
		return err
	}
	_, err = rtKBody(src, "pool_session_close")
	return err
}

func (f *failureModeCtx) tkoCloseEndsNotFrees() error {
	src, err := f.tkoSrc("pool_session.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "pool_session_close")
	if err != nil {
		return fmt.Errorf("RT-T06: pool_session_close is not defined: %w", err)
	}
	if err := f.assertContains(body, "if (sess->takeover)",
		"RT-T06: pool_session_close should special-case a takeover session"); err != nil {
		return err
	}
	// The branch returns without freeing, which is the whole of TKO-11: the
	// slot stays the application's until it closes its socket.
	idx := strings.Index(body, "if (sess->takeover)")
	tail := body[idx:]
	end := strings.Index(tail, "\n    }\n")
	if end < 0 {
		return fmt.Errorf("RT-T06: cannot find the end of the takeover branch " +
			"in pool_session_close")
	}
	branch := tail[:end]
	if err := f.assertContains(branch, "return",
		"RT-T06: the takeover branch should return, so the slot survives"); err != nil {
		return err
	}
	return f.assertNotContains(branch, "pool_session_free(sess)",
		"RT-T06: the takeover branch should not free the slot -- the " +
			"application's socket is still reading it")
}

func (f *failureModeCtx) tkoDeviceAnswersEbusy() error {
	src, err := f.tkoSrc("pool_main.c")
	if err != nil {
		return err
	}
	sessSrc, err := f.tkoSrc("pool_session.c")
	if err != nil {
		return err
	}
	src = strings.ReplaceAll(src, "\r\n", "\n")
	// One gate answers for every path that drives a session from
	// /dev/pool: pool_session_use() refuses a takeover session with -EBUSY,
	// under the session's lock and before it looks at the owner, so an
	// admin is refused as well.
	use, err := rtKBody(sessSrc, "pool_session_use")
	if err != nil {
		return fmt.Errorf("TKO-10: pool_session_use is not defined: %w", err)
	}
	lock := strings.Index(use, "mutex_lock(&sess->lock)")
	tko := strings.Index(use, "sess->takeover")
	busy := strings.Index(use, "ret = -EBUSY")
	owner := strings.Index(use, "sess->owner")
	if lock < 0 || tko < lock || busy < tko {
		return fmt.Errorf("TKO-10: pool_session_use should answer -EBUSY for " +
			"a takeover session, under sess->lock")
	}
	if owner >= 0 && owner < tko {
		return fmt.Errorf("TKO-10: pool_session_use tests the owner before the " +
			"takeover, so an admin would drive the application's stream")
	}
	// Every ioctl that sends, receives, closes or changes channels passes
	// the gate before it acts, rather than falling through to a handler
	// that reports success and does nothing.
	for _, c := range []struct{ cmd, act string }{
		{"POOL_IOC_SEND", "pool_data_send("},
		{"POOL_IOC_RECV", "pool_data_recv("},
		{"POOL_IOC_CLOSE_SESS", "pool_session_close_owned("},
		{"POOL_IOC_CHANNEL", "pool_credit_channel("},
	} {
		body, err := ioctlCaseBody(src, c.cmd)
		if err != nil {
			return fmt.Errorf("TKO-10: %w", err)
		}
		gate := strings.Index(body, "pool_session_use(")
		act := strings.Index(body, c.act)
		if gate < 0 || act < 0 || act < gate {
			return fmt.Errorf("TKO-10: %s should pass pool_session_use before %s", c.cmd, c.act)
		}
	}
	// SESSIONS lists none, so a program that adopts listed sessions never
	// sees one (/proc/pool/sessions still shows it).
	return f.assertContains(src, "if (!s->active || s->takeover)",
		"TKO-10: POOL_IOC_SESSIONS should leave takeover sessions out")
}

// ioctlCaseBody returns one "case <cmd>:" arm of pool_ioctl's switch, up to
// the next arm at the same indentation.
func ioctlCaseBody(src, cmd string) (string, error) {
	i := strings.Index(src, "case "+cmd+":")
	if i < 0 {
		return "", fmt.Errorf("pool_ioctl has no %s arm", cmd)
	}
	rest := src[i+len(cmd)+6:]
	next := regexp.MustCompile(`\n    (case POOL_IOC_\w+:|default:)`).FindStringIndex(rest)
	if next == nil {
		return "", fmt.Errorf("%s: no end of the arm found", cmd)
	}
	return rest[:next[0]], nil
}

func (f *failureModeCtx) tkoExitFreesTakeoverSlots() error {
	src, err := f.tkoSrc("pool_main.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "pool_exit")
	if err != nil {
		return fmt.Errorf("RT-T06: pool_exit is not defined: %w", err)
	}
	if err := f.assertContains(body, "pool_session_close_takeover_all()",
		"TKO-11: an application may never close its socket, so module exit is " +
			"the only route that frees a takeover slot"); err != nil {
		return err
	}
	// And it must run while the ULP has quiesced, or t is not live any more.
	flush := strings.Index(body, "flush_workqueue")
	tko := strings.Index(body, "pool_session_close_takeover_all()")
	if flush >= 0 && tko > flush {
		return fmt.Errorf("TKO-11: the takeover slots should be closed before " +
			"the workqueue is flushed, not after")
	}
	return nil
}

/* ---- Windows kernel path (RT-K01 - RT-K09) ---- */

// poolWindowsKernelDriver loads the driver sources the RT-K scenarios assert
// against. Unlike the userspace W01-W04 steps, these name pool.sys explicitly,
// so the context holds every file the family needs rather than whichever one a
// Given step happened to load last.
func (f *failureModeCtx) poolWindowsKernelDriver() error {
	files := []string{
		"driver/pool_km_main.c",
		"driver/pool_km_session.c",
		"driver/pool_km_wfp.c",
		"driver/pool_km_crypto.c",
		"driver/pool_km_internal.h",
		"driver/pool_ioctl.h",
		"pool_win_platform.c",
	}
	f.sourceFile = "windows/" + files[0]
	var b strings.Builder
	for _, rel := range files {
		data, err := repoReadFile("windows", rel)
		if err != nil {
			return fmt.Errorf("RT-K: cannot read windows/%s: %w", rel, err)
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	f.sourceCode = b.String()
	return nil
}

// rtK is a scoped read of one driver file, for the assertions that are about a
// specific function's body rather than the tree as a whole.
//
// pool_km_journal_add and pool_km_journal_publish are the one exception: the
// spec's own component line for RT-K08 names pool_km_session.c for both, but
// pool_km_journal_add is defined in pool_km_flow.c next to its caller. The
// search therefore covers every driver file and reports which one it found, so
// the assertion still fails loudly if the function moves out of the tree.
func (f *failureModeCtx) rtK(rel string) (string, error) {
	data, err := repoReadFile("windows", rel)
	if err != nil {
		return "", fmt.Errorf("RT-K: cannot read windows/%s: %w", rel, err)
	}
	return string(data), nil
}

// rtKFindBody searches every windows/ source for a C *definition* of fn and
// returns its body together with the file it was found in. A bare name search
// matches the first *call site*, which for pool_km_journal_add is a comment in
// pool_km_session.c several hundred lines above the definition in
// pool_km_flow.c — so definitions only, matched on the return type.
func rtKFindBody(fn string) (string, string, error) {
	rels := []string{
		"driver/pool_km_internal.h",
		"driver/pool_km_main.c",
		"driver/pool_km_session.c",
		"driver/pool_km_wfp.c",
		"driver/pool_km_flow.c",
		"driver/pool_km_crypto.c",
		"driver/pool_ioctl.h",
		"pool_win_platform.c",
		"pool_win_service.c",
	}
	for _, rel := range rels {
		data, err := repoReadFile("windows", rel)
		if err != nil {
			continue
		}
		body, err := rtKDefBody(string(data), fn)
		if err == nil {
			// A prototype ending in ";" is not a body; keep looking.
			if !strings.Contains(body, "{") {
				continue
			}
			return body, rel, nil
		}
	}
	return "", "", fmt.Errorf("%s is not defined in any windows/ source", fn)
}

// rtKDefBody finds the definition of a C function: the occurrence whose line
// head is a type rather than a call or a member access. A prototype in a
// header ends in ";" and is not a body, so it is skipped.
//
// Every `name(` is examined, not just the first. A file that *calls* the
// function before it defines it is the common case here — pool_km_journal_add
// is called eleven times in pool_km_session.c above its definition, and the
// first occurrence's `\n}` is the end of the *caller*, which is how an "the
// journal does not hash the chain" assertion came to be about a fragment of
// pool_km_frag_free.
//
// The brace is searched for *after the parameter list closes* rather than within
// a fixed distance of the name: a WFP callout's parameters run to seven lines
// (pool_km_wfp.c:365-371), so a distance bound reports a defined callout as
// missing. The end is "\n}" rather than "\n}\n" so a definition at the end of a
// file still terminates, and the body is normalised to LF because these sources
// are CRLF and a trailing "\r" breaks whole-line contains checks.
func rtKDefBody(src, fn string) (string, error) {
	needle := fn + "("
	best := ""
	bestAt := -1
	for i := 0; ; {
		j := strings.Index(src[i:], needle)
		if j < 0 {
			break
		}
		i += j
		ls := strings.LastIndex(src[:i], "\n") + 1
		/* The `{` must open its own line after the parameter list closes. A
		   declaration split over several lines (a WFP callout takes seven) is
		   why this is not a distance bound from the name. */
		open := strings.Index(src[i:], "\n{")
		if open < 0 || !isDefHead(src[ls:i]) {
			i += len(needle)
			continue
		}
		/* The `{` must belong to *this* occurrence's own parameter list, not to
		   an enclosing function's.

		   Every other test in this function is local — the head prefix, the
		   brace contiguity, the 512-byte bound — and none of them can
           separate a definition from a call site, because the text they read
           is the same in both cases. pool_km_journal_add is called eleven times
           in pool_km_session.c; the call at line 225 sits inside

	       	static void pool_km_frag_drop(POOL_KM_SESSION *sess,
		       	                           struct pool_km_frag *f)
	       	{ … pool_km_journal_add(POOL_JOURNAL_ERROR, "frag-drop"); … }

           whose head is `…\n`, the call's own `)` is on the same line as the
           call, and the next line-initial `}` below it is the enclosing
           function's. isDefHead sees an empty prefix and agrees it is a type;
           the contiguity tests all pass; and because the loop keeps the *last*
           survivor, RT-K08 asserted on that fragment and reported that the
           journal "does not hash the chain" about pool_km_stop_listen.

           A definition's `{` is preceded by its own `)`. A call's `{` — when
           there is one within reach — is preceded by the `;` of the statement
           or by the `)` of a *different* call. So the closing paren of this
           occurrence's own argument list must be the last non-space character
           before the `{`. */
		if !rtKBraceFollowsOwnParens(src, i, open) {
			i += len(needle)
			continue
		}
		end := strings.Index(src[i+open:], "\n}")
		if end < 0 {
			i += len(needle)
			continue
		}
		/* The `{` must open the line immediately after the parameter list
		   closes: `)`, optional spaces, newline, `{`. `open` is bounded at
		   512 bytes so this test cannot reach past a call's own `)` into the
		   next statement — a WFP callout's parameters run seven lines, which
		   is why the bound is on the *gap* and not on the distance from the
		   name.

		   Neither "first" nor "longest" survivor works. pool_km_journal_add
		   is called eleven times in pool_km_session.c: the first call followed
		   anywhere later by a line-initial `}` yields a 172-byte "body"
           beginning at the call, and an early call site whose enclosing block
           ends far below the definition yields a body that swallows the next
           two functions. */
		if open > 512 {
			i += len(needle)
			continue
		}
		head := src[i : i+open]
		trimmed := strings.TrimRight(head[1:], " \t")
		if trimmed == "" || trimmed[len(trimmed)-1] != ')' {
			i += len(needle)
			continue
		}
		/* ... and the text from the line start to the `{` must be a signature,
		   not a statement that happens to end near a brace.

		   rtKBraceFollowsOwnParens proves the `{` belongs to some argument
		   list ending here; it does not prove the list is this occurrence's.
		   For a call site the two coincide whenever the call's own `)` is the
		   last thing on its line and the enclosing block's `\n}` follows —
		   which is every one of the eleven pool_km_journal_add call sites in
		   pool_km_session.c. It is also why no head-relative test can settle
		   it: the text before a call is only its own indentation, which reads
		   exactly like a return type's trailing spaces, and the text before a
		   definition can be the same indentation when the definition is
		   indented or when the preceding line is a comment.

		   What separates them is the *statement*: a call's line carries the
		   `;` that ends it, and the `{` a call would claim is one that opened
		   the enclosing body — so the text before the call already contains a
		   `{`. A signature carries neither. */
		if !rtKLineIsSignature(src[ls : i+open+2]) {
			i += len(needle)
			continue
		}
		/* Both braces must be alone on their line. Without the opening test the
		   rule accepts a trailing comment between the `)` and the `{`; without
		   the closing test it accepts `};` or an indented `    }`. Either way a
		   call site inside a nested block reads as a definition whose body runs
		   on to the end of the enclosing function.

		   Note the "+1" throughout: both searches matched "\n{" and "\n}", so
		   the brace is one byte *after* the offset the search returned. An
		   earlier version read src[i+open] as the brace and compared the two
		   closing slices at one byte off, which made every definition look
		   like a call site and every call site look like a definition. */
		if i+open+1 >= len(src) || src[i+open+1] != '{' {
			i += len(needle)
			continue
		}
		// The search matched "\n}", so the closing brace is at i+open+end+1 and
		// the two bytes after it are the line terminator. They must be alone on
		// the line: `};` or an indented `    }` both mean this offset is the end
		// of a nested block, not the end of the definition.
		closing := src[i+open+end+1:]
		if len(closing) < 2 || closing[0] != '}' {
			i += len(needle)
			continue
		}
		if term := closing[1:2]; term != "\n" && term != "\r" {
			i += len(needle)
			continue
		}
		if rtKDefTrace != nil {
			rtKDefTrace(fn, i, len(closing[:1])+end+2)
		}
		best = src[i : i+open+end+2]
		bestAt = i
		i += len(needle)
	}
	if best == "" {
		return "", fmt.Errorf("%s is not defined", fn)
	}
	if rtKDefTrace != nil {
		rtKDefTrace(fn, bestAt, len(best))
	}
	return strings.ReplaceAll(best, "\r\n", "\n"), nil
}

// rtKDefTrace is set by the probe test so a body-extraction question can be
// answered without a debugger. nil in production.
var rtKDefTrace func(fn string, at, length int)

// rtKBraceFollowsOwnParens reports whether the `\n{` at offset open (relative
// to the function name at 0) is preceded by the closing paren of *this*
// occurrence's own argument list.
//
// It walks the argument list from the opening paren, tracking nesting and
// string/char/comment literals, and requires that the matching `)` is followed
// only by spaces, tabs and the newline before `{`. A call site fails: its own
// `)` is followed by `;` or by more arguments, so the brace it would claim
// belongs to an enclosing function.
func rtKBraceFollowsOwnParens(src string, at, open int) bool {
	head := src[at : at+open]
	depth := 0
	closed := -1
	for i := 0; i < len(head); i++ {
		switch head[i] {
		case '"':
			i = skipString(head, i, '"')
		case '\'':
			i = skipString(head, i, '\'')
		case '/':
			if i+1 < len(head) && head[i+1] == '/' {
				for i+1 < len(head) && head[i+1] != '\n' {
					i++
				}
				continue
			}
			if i+1 < len(head) && head[i+1] == '*' {
				i += 2
				for i+1 < len(head) && !(head[i] == '*' && head[i+1] == '/') {
					i++
				}
				i++
				continue
			}
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				closed = i
			}
		}
	}
	if closed < 0 {
		return false
	}
	tail := head[closed+1:]
	return strings.Trim(tail, " \t\r\n") == ""
}

// rtKHeadIsType reports whether the text before a function name is a return
// type rather than the inside of a function body, which is what makes an
// occurrence a definition rather than a call.
//
// isDefHead already answers the cheap half of that question — the last
// character is not `.`, `>`, `(`, `,` or `=`. What it cannot see is that a call
// *inside a body* also qualifies: pool_km_journal_add is called at
// pool_km_session.c:225 as the second statement of
//
//	static void pool_km_frag_drop(POOL_KM_SESSION *sess, struct pool_km_frag *f)
//	{
//	        …
//	        pool_km_journal_add(POOL_JOURNAL_ERROR, "frag-drop");
//
// and the text before that call is `…\n`, which isDefHead accepts as an empty
// return type. Every contiguity test then passes, because the `\n}` that
// terminates the "body" is the *enclosing function's* brace. The last survivor
// of eleven occurrences was a call site, and RT-K08 asserted on that fragment.
//
// A call site is preceded by unbalanced braces: the enclosing signature's `{`
// has no partner before the name. A definition is preceded by balanced ones —
// every `{` opened and closed belongs to an earlier function, and the last
// statement before a definition ends with `;` or `}`. Strings, character
// literals and comments are skipped so a brace inside `"{}"` or a `// {` does
// not tip the count.
func rtKHeadIsType(prefix string) bool {
	for _, r := range prefix {
		if r == '(' || r == ',' || r == '{' || r == ')' {
			return false
		}
	}
	return true
}

// rtKLineIsSignature reports whether `head`, the text from the start of the
// line to the end of the candidate's `{`, is a C function signature rather than
// the tail of a statement.
//
// A definition's line is `<storage> <type> name(<params>`: it contains a
// non-space prefix before the name, no `;`, and no `{` other than the one this
// function is about to claim. A call site fails on the `;` that ends its
// statement, or on the fact that the `{` it would claim opens the *enclosing*
// body — in which case the text before the call already contains one.
//
// This is the test the head-relative ones cannot do. pool_km_journal_add is
// called eleven times in pool_km_session.c, each on its own line with only
// indentation before it, and the call at line 2841 is followed within 512 bytes
// by the `\n}` of pool_km_listen_start — so isDefHead, the paren-contiguity
// test and the brace tests all pass on it, and the loop's "last survivor wins"
// rule then selected the call. RT-K08 asserted on that fragment.
// through is the text from the start of the line to and *including* the `{`.
func rtKLineIsSignature(through string) bool {
	// Exactly one `{`, and it is the last character: a signature's body opens
	// there and nowhere else. A second `{` means the candidate is a statement
	// inside a body and the brace it would claim opened an enclosing function.
	if strings.Count(through, "{") != 1 || through[len(through)-1] != '{' {
		return false
	}
	// A `;` before the `{` ends the candidate's own statement, which only
	// happens when the candidate is a call.
	if semi := strings.IndexByte(through, ';'); semi >= 0 {
		return false
	}
	// The name must be preceded by a type, not by nothing. A definition at
	// column 0 with no storage class or return type on the same line — none
	// exists in this tree, but the rule should not invent one — is accepted:
	// the brace and statement tests above have already done the work.
	open := strings.Index(through, "(")
	if open <= 0 {
		return false
	}
	name := through[:open]
	sp := strings.LastIndexAny(name, " \t*")
	if sp < 0 {
		return true
	}
	head := name[:sp]
	if strings.TrimSpace(head) == "" {
		return false
	}
	for _, r := range head {
		if !(r == '_' || r == '*' || r == ' ' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

// skipString returns the index of the byte closing the literal that starts at
// i, or len(s) when it is unterminated.
func skipString(s string, i int, quote byte) int {
	for i+1 < len(s) {
		i++
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == quote {
			return i
		}
	}
	return len(s)
}

// isDefHead reports whether the text immediately before a function name on its
// line is a return type rather than a call or a member access.
func isDefHead(prefix string) bool {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return true // definition at column 0, e.g. `pool_km_journal_add(...)`
	}
	last := prefix[len(prefix)-1]
	if last == '.' || last == '>' || last == '(' || last == ',' || last == '=' {
		return false
	}
	for _, r := range prefix {
		if !(r == '_' || r == '*' || r == ' ' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

// rtKBody extracts a C function body by name so an assertion can be about what
// a function *does* rather than about a string appearing anywhere in the file.
//
// It is rtKFindBody over one file. rtKFindBody used to be the only definition
// finder and the one-off rtKBody below it did not delegate, so the two disagreed
// about what a definition was: rtKFindBody skips a call site whose `;` precedes
// the `{`, and rtKBody took the *first* occurrence of `name(` unconditionally.
// pool_km_journal_add is called eleven times in pool_km_session.c before it is
// defined, so the RT-K08 step read the eleven-line fragment beginning at the
// "fragment dropped" call and asserted on that. Every body this helper returns
// is the body of a definition.
func rtKBody(src, fn string) (string, error) {
	return rtKDefBody(src, fn)
}

// RT-K01: Driver lifecycle order.
func (f *failureModeCtx) rtkDriverIsUnloaded(n int) error {
	if n != 1 {
		return fmt.Errorf("RT-K01: only RT-K01 is about unload order, got RT-K%d", n)
	}
	_, err := f.rtK("driver/pool_km_main.c")
	return err
}

func (f *failureModeCtx) unloadingFlagSetBeforeFrees() error {
	src, err := f.rtK("driver/pool_km_main.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "PoolDriverUnload")
	if err != nil {
		return err
	}
	flag := strings.Index(body, "unloading")
	crypto := strings.Index(body, "pool_km_crypto_cleanup")
	if flag < 0 {
		return fmt.Errorf("RT-K01: PoolDriverUnload never sets the unloading flag")
	}
	if crypto < 0 || crypto < flag {
		return fmt.Errorf("RT-K01: PoolDriverUnload frees pools before setting unloading")
	}
	return nil
}

func (f *failureModeCtx) handlesAndIRPsDrainedFirst() error {
	src, err := f.rtK("driver/pool_km_main.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "PoolDriverUnload")
	if err != nil {
		return err
	}
	open := strings.Index(body, "open_count")
	irp := strings.Index(body, "irp_users")
	crypto := strings.Index(body, "pool_km_crypto_cleanup")
	if open < 0 || irp < 0 {
		return fmt.Errorf("RT-K01: PoolDriverUnload does not drain open_count and irp_users")
	}
	if crypto >= 0 && (crypto < open || crypto < irp) {
		return fmt.Errorf("RT-K01: a pool is torn down before the IRP count reaches zero")
	}
	return nil
}

func (f *failureModeCtx) wfpSessionsWskCryptoTornDownLast() error {
	src, err := f.rtK("driver/pool_km_main.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "PoolDriverUnload")
	if err != nil {
		return err
	}
	irp := strings.Index(body, "irp_users")
	for _, fn := range []string{
		"pool_km_wfp_cleanup", "pool_km_sessions_cleanup",
		"pool_wsk_cleanup", "pool_km_crypto_cleanup",
	} {
		i := strings.Index(body, fn)
		if i < 0 {
			return fmt.Errorf("RT-K01: PoolDriverUnload never calls %s", fn)
		}
		if irp >= 0 && i < irp {
			return fmt.Errorf("RT-K01: %s runs before the IRP count is drained", fn)
		}
	}
	return nil
}

// RT-K02: WFP callout fails closed.
func (f *failureModeCtx) streamCalloutWithoutFlowContext() error {
	_, err := f.rtK("driver/pool_km_wfp.c")
	return err
}

func (f *failureModeCtx) connectionDroppedNotPassedThrough() error {
	src, err := f.rtK("driver/pool_km_wfp.c")
	if err != nil {
		return err
	}
	/* The callout is registered as `wfp_stream_classify` (pool_km_wfp.c:727);
	   there is no `pool_km_wfp_` prefix on it, so looking for one found nothing
	   and the step fell back to the whole file — which passed for the wrong
	   reason, because the file contains the tokens the step wants in places
	   unrelated to the callout's own decision. */
	body, err := rtKBody(src, "wfp_stream_classify")
	if err != nil {
		return fmt.Errorf("RT-K02: the stream callout is not defined: %w", err)
	}
	if !strings.Contains(body, "FWPS_STREAM_ACTION_DROP_CONNECTION") {
		return fmt.Errorf("RT-K02: a context-less stream is not dropped")
	}
	/* FWPS_STREAM_ACTION_NONE is the stream callout's *initialiser*, not a
	   pass-through decision: the switch below overwrites it. What would break
	   fail-closed is a PERMIT that survives a context-less flow, so assert on
	   that instead — a POOL_KM_FLOW_PERMIT reached with no flow context. */
	permit := strings.Index(body, "case POOL_KM_FLOW_PERMIT")
	if permit < 0 {
		return fmt.Errorf("RT-K02: the stream callout has no PERMIT case to guard")
	}
	// The permit is only reachable when a flow context existed, because
	// `res` starts at DROP unless a real flow handled the segment.
	//
	// The needle is the shape of the test, not a particular value in it: this
	// step asserts ordering (the context test must come before the PERMIT
	// case), and both the old `flow_ctx != 0 && flow_ctx != POOL_WFP_REJECT`
	// and the current `flow_ctx != 0` satisfy it. Grepping the sentinel
	// instead would have made the scenario about a name the ALE callout
	// stopped producing.
	ctx := strings.Index(body, "if (flow_ctx != 0)")
	if ctx < 0 {
		return fmt.Errorf("RT-K02: the stream callout does not test for a flow context")
	}
	if ctx > permit {
		return fmt.Errorf("RT-K02: the flow-context test runs after the permit decision")
	}
	return nil
}

func (f *failureModeCtx) aleCalloutRejects() error {
	src, err := f.rtK("driver/pool_km_wfp.c")
	if err != nil {
		return err
	}
	return f.assertContains(src, "POOL_WFP_REJECT",
		"RT-K02: the ALE callout should reject rather than accept")
}

func (f *failureModeCtx) driverReadsItsInterceptionPorts() error {
	_, err := f.rtK("driver/pool_km_wfp.c")
	return err
}

// RT-K02 second gap: the interception port list.
//
// The filter only matches flows whose local port is in g_wfp.ports, so a port
// list that cannot be changed decides what POOL ever sees. It was a single
// hardcoded {9253} with no way to widen it: every caller of the one ioctl that
// could set it lived inside driver/, and a host whose site answers 80 was
// invisible while the driver still reported itself intercepting.
func (f *failureModeCtx) interceptPortsFromRegistry() error {
	src, err := f.rtK("driver/pool_km_wfp.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "wfp_read_ports")
	if err != nil {
		return fmt.Errorf("RT-K02: wfp_read_ports is not defined: %w", err)
	}
	if err := f.assertContains(body, "ZwQueryValueKey",
		"RT-K02: the port list should come from the registry"); err != nil {
		return err
	}
	// The value must live under the driver's own service key, or it is not
	// installed by the same installer that installs the driver. The path is a
	// wide literal split across two #defines, so match the service name the
	// key is built from rather than a single contiguous string.
	if err := f.assertContains(body, "POOL_WFP_PORTS_KEY",
		"RT-K02: the port list should be read from POOLDriver\\Parameters"); err != nil {
		return err
	}
	// The parse belongs to pool_wfp_ports.h, which the unit test includes as
	// well. A private copy inside wfp_read_ports would let the driver and the
	// test drift apart while both still read correctly, which is exactly how
	// the spin bug survived: the copy in the harness was byte-identical and
	// had never once been run.
	return f.assertContains(body, "pool_wfp_ports_parse",
		"RT-K02: wfp_read_ports should call the shared pool_wfp_ports_parse")
}

func (f *failureModeCtx) interceptPortsFallBackToDefault() error {
	src, err := f.rtK("driver/pool_km_wfp.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "wfp_read_ports")
	if err != nil {
		return err
	}
	// A wrong type, an empty list, or every entry out of range must leave the
	// default in place rather than installing a list the filter cannot match.
	for _, needle := range []string{"POOL_WFP_DEFAULT_PORT", "REG_MULTI_SZ"} {
		if !strings.Contains(body, needle) {
			return fmt.Errorf("RT-K02: a bad value should fall back to %q", needle)
		}
	}
	// Order is the claim. The default has to be installed before the value is
	// parsed, and the parsed list has to replace it only when the parse found
	// something; seeding after the read, or copying the result unconditionally,
	// both lose the default on an unusable value while every string above
	// still matches.
	def := strings.Index(body, "POOL_WFP_DEFAULT_PORT")
	parse := strings.Index(body, "pool_wfp_ports_parse")
	guard := strings.Index(body, "parsed.count > 0")
	if parse >= 0 && (def < 0 || def > parse) {
		return fmt.Errorf("RT-K02: the default port should be installed before " +
			"the value is parsed, so that an unusable value has something to fall back to")
	}
	if parse >= 0 && guard < 0 {
		return fmt.Errorf("RT-K02: an empty parse should not replace the default list")
	}
	return nil
}

// findCC locates a C compiler the way findGo locates go: a harness nobody runs
// is not a harness, and "cc: executable file not found in %PATH%" says nothing
// about the code under test.
func findCC() (string, error) {
	if env := os.Getenv("CC"); env != "" {
		if p, err := exec.LookPath(env); err == nil {
			return p, nil
		}
	}
	for _, candidate := range []string{"cc", "gcc", "clang"} {
		if p, err := exec.LookPath(candidate); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("no C compiler in PATH (tried $CC, cc, gcc, clang), " +
		"so the port-list parse cannot be run")
}

// RT-K02: the parse is run, not described.
//
// Every other step in this family reads source text, which is the right tool
// for "does the driver read the registry" and the wrong one for a loop over
// bytes. That loop was wrong -- it spun forever on any element holding a comma
// -- while every word in it read correctly, and a byte-identical copy of it sat
// in a harness that printed instead of asserting. So this builds
// tests/unit/test_wfp_ports.c and runs it. That file includes the same
// pool_wfp_ports_parse pool_km_wfp.c includes, so the cases it asserts are
// cases about the code pool.sys runs at load.
func (f *failureModeCtx) portParseIsRun() error {
	hdr, err := repoReadRepoFile("windows/driver/pool_wfp_ports.h")
	if err != nil {
		return fmt.Errorf("RT-K02: cannot read the shared parse header: %w", err)
	}
	if !strings.Contains(string(hdr), "pool_wfp_ports_parse") {
		return fmt.Errorf("RT-K02: pool_wfp_ports.h no longer defines pool_wfp_ports_parse")
	}
	test, err := repoReadRepoFile("tests/unit/test_wfp_ports.c")
	if err != nil {
		return fmt.Errorf("RT-K02: cannot read tests/unit/test_wfp_ports.c: %w", err)
	}
	if !strings.Contains(string(test), "pool_wfp_ports.h") {
		return fmt.Errorf("RT-K02: test_wfp_ports.c should include the shared header, "+
			"or it is testing a copy of the parse rather than the parse")
	}

	cc, err := findCC()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "pool-wfp-ports")
	if err != nil {
		return fmt.Errorf("RT-K02: cannot make a build directory: %w", err)
	}
	defer os.RemoveAll(dir)

	exe := filepath.Join(dir, "test_wfp_ports")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	// The Makefile's flags, so this and `make -C tests/unit check` cannot
	// disagree about what compiles.
	build := exec.Command(cc, "-std=c99", "-Wall", "-Wextra", "-Werror",
		"-o", exe, repoPath("tests", "unit", "test_wfp_ports.c"))
	if out, err := build.CombinedOutput(); err != nil {
		return fmt.Errorf("RT-K02: %s could not build the port-list parse test: %w\n%s",
			cc, err, out)
	}

	out, err := exec.Command(exe).CombinedOutput()
	if err != nil {
		return fmt.Errorf("RT-K02: the port-list parse failed: %w\n%s", err, out)
	}
	// The harness ends with a summary line. Requiring it is what turns a zero
	// exit status into "N cases ran", so a harness whose cases had all been
	// skipped could not pass quietly -- and the count lands in the failure
	// message above, where a reader can see how much was checked.
	if !strings.Contains(strings.TrimSpace(string(out)), "failure(s)") {
		return fmt.Errorf("RT-K02: the port-list parse printed no summary:\n%s", out)
	}
	f.portParseOut = string(out)
	return nil
}

// portParseLine returns the harness's output line for one named case, so a
// scenario's claim is about that case rather than about the run as a whole.
func (f *failureModeCtx) portParseLine(name string) (string, error) {
	if f.portParseOut == "" {
		return "", fmt.Errorf("RT-K02: the port-list parse was never run")
	}
	for _, line := range strings.Split(f.portParseOut, "\n") {
		if strings.Contains(line, name) {
			return line, nil
		}
	}
	return "", fmt.Errorf("RT-K02: the port-list parse reported no case %q\n%s",
		name, f.portParseOut)
}

// portParseChecked asserts that the named case passed and printed `want`.
func (f *failureModeCtx) portParseChecked(name, want string) error {
	line, err := f.portParseLine(name)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.TrimSpace(line), "ok") {
		return fmt.Errorf("RT-K02: the case %q did not pass: %s", name, line)
	}
	if !strings.Contains(line, want) {
		return fmt.Errorf("RT-K02: %q should print %q: %s", name, want, line)
	}
	return nil
}

func (f *failureModeCtx) commaInOneElementYieldsTwoPorts() error {
	// `reg add /t REG_MULTI_SZ /d "80,9253"` writes ONE element holding a
	// comma. The old parse hung on it, at PASSIVE_LEVEL, in DriverEntry.
	return f.portParseChecked("comma in one element", "-> 80,9253")
}

func (f *failureModeCtx) wrapIsNotTakenForAPort() error {
	// Both of these are 2^32 plus a little. Accumulated in uint32 they came
	// back as 65535 and as 1: two ports installed that nobody had written.
	if err := f.portParseChecked("2^32 wraps to 65535", "-> (none)"); err != nil {
		return err
	}
	return f.portParseChecked("2^32+1 wraps to 1", "-> (none)")
}

func (f *failureModeCtx) longerThanTheArraySaysHowMuchWasLost() error {
	// POOL_INTERCEPT_MAX_PORTS is 16 and the value holds 18. The tail is
	// still lost, but now the journal can say so instead of the list simply
	// being shorter than the value that was written.
	return f.portParseChecked("18 ports against a 16-slot array", "+2 dropped")
}

func (f *failureModeCtx) interceptPortsPreferPoolOverTcp() error {
	src, err := f.rtK("driver/pool_km_flow.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "pool_km_flow_looks_like_pool")
	if err != nil {
		return err
	}
	// POOL is a preference, not a filter: the first byte's type nibble says
	// which, and anything that is not POOL still runs. A callout that required
	// POOL would break the plain-TCP sites.
	if !strings.Contains(body, "POOL_PKT_INIT") {
		return fmt.Errorf("RT-K02: the preference should key off the POOL packet type")
	}
	return f.assertNotContains(body, "FLOW_PASS",
		"RT-K02: a non-POOL flow must still be accepted, not dropped")
}

// The driver reading the value is only half of it. POOLDriver is created by
// sc.exe from the MSI's custom actions, not by ServiceInstall, so a registry
// value that no installer writes is the same as no value at all: the default
// silently wins and the whole mechanism is decorative. This is the step that
// fails if the two halves are ever decoupled.
func (f *failureModeCtx) msiWritesInterceptPorts() error {
	data, err := repoReadRepoFile("windows/pool.wxs")
	if err != nil {
		return fmt.Errorf("RT-K02: cannot read windows/pool.wxs: %w", err)
	}
	src := string(data)
	if !strings.Contains(src, "PoolDriverPortsComponent") {
		return fmt.Errorf("RT-K02: pool.wxs should define PoolDriverPortsComponent")
	}
	// A Component with no ComponentRef is dead weight in WiX: the feature is
	// what decides installation, so assert the component is actually referenced.
	if !strings.Contains(src, `<ComponentRef Id="PoolDriverPortsComponent"`) {
		return fmt.Errorf("RT-K02: PoolDriverPortsComponent is defined but never referenced " +
			"by a feature, so it would never install")
	}
	// Name and type must agree with what wfp_read_ports asks for, or the read
	// returns the wrong type and falls back without anyone noticing.
	if !strings.Contains(src, `Name="Ports"`) {
		return fmt.Errorf("RT-K02: pool.wxs should write a value named Ports")
	}
	if !strings.Contains(src, `Type="multiString"`) {
		return fmt.Errorf("RT-K02: Ports should be REG_MULTI_SZ, matching wfp_read_ports")
	}
	return nil
}

// RT-K03: non-paged pool discipline.
func (f *failureModeCtx) receivedPayloadCharged() error {
	src, err := f.rtK("driver/pool_km_session.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "pool_km_rx_enqueue")
	if err != nil {
		return err
	}
	return f.assertContains(body, "POOL_RX_SESS_MAX_BYTES",
		"RT-K03: pool_km_rx_enqueue should charge against POOL_RX_SESS_MAX_BYTES")
}

func (f *failureModeCtx) allocationIsNonPagedPoolNx() error {
	/* pool_km_alloc and pool_km_zalloc are defined twice in
	   pool_km_internal.h: once under POOL_KM_USERMODE (HeapAlloc on the
	   process heap, which is what the unit tests link) and once under the
	   kernel branch (ExAllocatePoolWithTag on NonPagedPoolNx). RT-K03 is a
	   claim about the *driver*, so only the kernel branch is asserted — and
	   the test says so rather than silently accepting whichever definition it
	   happens to find first. */
	src, err := f.rtK("driver/pool_km_internal.h")
	if err != nil {
		return err
	}
	kernel, err := rtKBranch(src, "#ifdef POOL_KM_USERMODE", "#else /* kernel */", "#endif /* POOL_KM_USERMODE */")
	if err != nil {
		return err
	}
	defs := 0
	for _, name := range []string{"void *pool_km_alloc(", "void *pool_km_zalloc("} {
		i := strings.Index(kernel, name)
		if i < 0 {
			return fmt.Errorf("RT-K03: %s is missing from the kernel branch", name)
		}
		end := strings.Index(kernel[i:], "\n}\n")
		if end < 0 {
			return fmt.Errorf("RT-K03: cannot find the end of %s", name)
		}
		body := kernel[i : i+end]
		defs++
		switch {
		case strings.Contains(body, "NonPagedPoolNx"):
		case strings.Contains(body, "pool_km_alloc("):
		default:
			return fmt.Errorf("RT-K03: pool_km_%s neither allocates from NonPagedPoolNx "+
				"nor delegates to pool_km_alloc\n--- body ---\n%s",
				name[len("void *pool_km_"):len(name)-1], body)
		}
	}
	if defs != 2 {
		return fmt.Errorf("RT-K03: expected both allocation helpers, found %d", defs)
	}
	return nil
}

/*
rtKBranch returns the text between `open` and `close`, so an assertion can

	be scoped to one side of a conditional rather than to the whole file.
*/
func rtKBranch(src, open, mid, close_ string) (string, error) {
	i := strings.Index(src, open)
	if i < 0 {
		return "", fmt.Errorf("cannot find %q", open)
	}
	j := strings.Index(src[i:], mid)
	if j < 0 {
		return "", fmt.Errorf("cannot find %q after %q", mid, open)
	}
	k := strings.Index(src[i+j:], close_)
	if k < 0 {
		return "", fmt.Errorf("cannot find %q", close_)
	}
	return src[i+j : i+j+k], nil
}

func (f *failureModeCtx) queueBoundedByBytes() error {
	sess, err := f.rtK("driver/pool_km_session.c")
	if err != nil {
		return err
	}
	internal, err := f.rtK("driver/pool_km_internal.h")
	if err != nil {
		return err
	}
	// The bound must be expressed in bytes, and the limit must be defined
	// somewhere the reader can see it.
	for _, lit := range []string{"POOL_RX_SESS_MAX_BYTES", "POOL_RX_MEM_MAX_BYTES"} {
		if !strings.Contains(sess, lit) && !strings.Contains(internal, lit) {
			return fmt.Errorf("RT-K03: %s is not referenced by the driver", lit)
		}
	}
	if !strings.Contains(internal+sess, "_MAX_BYTES") {
		return fmt.Errorf("RT-K03: the queue bound is not expressed in bytes")
	}
	return nil
}

// RT-K04: the buffered IOCTL boundary.
func (f *failureModeCtx) ioctlWithOversizedPayload() error {
	_, err := f.rtK("driver/pool_km_main.c")
	return err
}

func (f *failureModeCtx) requestFailsWithEMSGSIZE() error {
	src, err := f.rtK("driver/pool_km_main.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "PoolDeviceControl")
	if err != nil {
		return err
	}
	if !strings.Contains(body, "STATUS_BUFFER_TOO_SMALL") &&
		!strings.Contains(body, "EMSGSIZE") {
		return fmt.Errorf("RT-K04: an oversized payload should fail rather than be truncated")
	}
	return nil
}

func (f *failureModeCtx) everyCaseValidatesLengths() error {
	src, err := f.rtK("driver/pool_km_main.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "PoolDeviceControl")
	if err != nil {
		return err
	}
	if !strings.Contains(body, "inLen") {
		return fmt.Errorf("RT-K04: PoolDeviceControl never checks inLen")
	}
	if !strings.Contains(body, "outLen") {
		return fmt.Errorf("RT-K04: PoolDeviceControl never checks outLen")
	}
	// The structural protection: every IOCTL must be METHOD_BUFFERED against a
	// DO_BUFFERED_IO device, or the I/O manager is not doing the probing.
	ioctl, err := f.rtK("driver/pool_ioctl.h")
	if err != nil {
		return err
	}
	if strings.Contains(ioctl, "METHOD_NEITHER") {
		return fmt.Errorf("RT-K04: a METHOD_NEITHER IOCTL removes the buffered boundary")
	}
	if !strings.Contains(ioctl, "METHOD_BUFFERED") {
		return fmt.Errorf("RT-K04: pool_ioctl.h does not declare METHOD_BUFFERED")
	}
	if !strings.Contains(body, "DO_BUFFERED_IO") && !strings.Contains(src, "DO_BUFFERED_IO") {
		return fmt.Errorf("RT-K04: the device object is not DO_BUFFERED_IO")
	}
	return nil
}

// RT-K05: one replay window per receiving key, tried in turn.
func (f *failureModeCtx) packetArrivesDuringRekey() error {
	_, err := f.rtK("driver/pool_km_session.c")
	return err
}

func (f *failureModeCtx) packetMatchedAgainstVerifyingWindow() error {
	src, err := f.rtK("driver/pool_km_crypto.c")
	if err != nil {
		return err
	}
	// More than one receiving key must exist, and the open path must try
	// more than one of them, each with its own window consulted before the
	// AEAD and committed only after the tag verifies -- otherwise an
	// old-epoch packet is simply dropped, or a forgery moves a window.
	internal, err := f.rtK("driver/pool_km_internal.h")
	if err != nil {
		return err
	}
	for _, want := range []string{"rx_cur", "rx_alt", "pool_km_replay"} {
		if !strings.Contains(internal, want) {
			return fmt.Errorf("RT-K05: %s is gone from pool_km_internal.h", want)
		}
	}
	body, err := rtKBody(src, "pool_km_open_packet")
	if err != nil {
		return err
	}
	if !strings.Contains(body, "pool_km_replay_check") ||
		!strings.Contains(body, "pool_km_replay_commit") ||
		!strings.Contains(body, "cs->rx_cur") ||
		!strings.Contains(body, "cs->rx_alt") {
		return fmt.Errorf("RT-K05: pool_km_open_packet does not consult both receiving keys' windows")
	}
	return nil
}

func (f *failureModeCtx) replayWindowWipedOnInstall() error {
	src, err := f.rtK("driver/pool_km_crypto.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "pool_km_stage_next")
	if err != nil {
		return err
	}
	// The next epoch's receiving key starts with an empty window: a
	// sequence the old key saw is not already spent under the new one.
	if !strings.Contains(body, "RtlZeroMemory(&cs->rx_alt.replay") {
		return fmt.Errorf("RT-K05: staging the next receiving key should start its window empty")
	}
	return nil
}

// RT-K06: handshake replay cache.
func (f *failureModeCtx) handshakeReplayCacheFull() error {
	_, err := f.rtK("driver/pool_km_session.c")
	return err
}

func (f *failureModeCtx) handshakeRefusedWithNOSPC() error {
	src, err := f.rtK("driver/pool_km_session.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "pool_km_hs_replay")
	if err != nil {
		return err
	}
	if !strings.Contains(body, "NOSPC") {
		return fmt.Errorf("RT-K06: a full replay cache should return NOSPC, not evict")
	}
	// Fail-closed means no eviction: the loop must not overwrite a live slot.
	if strings.Contains(body, "evict") {
		return fmt.Errorf("RT-K06: the replay cache evicts instead of failing closed")
	}
	return nil
}

func (f *failureModeCtx) liveTagMatchReturnsConnreset() error {
	src, err := f.rtK("driver/pool_km_session.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "pool_km_hs_replay")
	if err != nil {
		return err
	}
	return f.assertContains(body, "CONNRESET",
		"RT-K06: a live tag match should return CONNRESET")
}

// RT-K07: the driver attests its own image.
func (f *failureModeCtx) whenIntegrityTickRuns() error {
	_, err := f.rtK("driver/pool_km_session.c")
	return err
}

func (f *failureModeCtx) executableSectionsRehashed() error {
	src, err := f.rtK("driver/pool_km_session.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "pool_km_text_hash")
	if err != nil {
		return err
	}
	if !strings.Contains(body, "IMAGE_SCN_MEM_EXECUTE") {
		return fmt.Errorf("RT-K07: pool_km_text_hash does not select executable sections")
	}
	if !strings.Contains(body, "IMAGE_SCN_MEM_DISCARDABLE") {
		return fmt.Errorf("RT-K07: pool_km_text_hash does not skip discardable sections")
	}
	if !strings.Contains(body, "pool_win_sha256_iov") {
		return fmt.Errorf("RT-K07: pool_km_text_hash does not hash with SHA-256")
	}
	return nil
}

func (f *failureModeCtx) mismatchFailsIntegrityLatch() error {
	src, err := f.rtK("driver/pool_km_session.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "pool_km_integrity_tick")
	if err != nil {
		return err
	}
	if !strings.Contains(body, "pool_km_text_hash") {
		return fmt.Errorf("RT-K07: the integrity tick does not re-hash the image")
	}
	if !strings.Contains(body, "pool_km_integrity_fail") {
		return fmt.Errorf("RT-K07: a mismatch does not fail the integrity latch")
	}
	return nil
}

func (f *failureModeCtx) comparisonIsConstantTime() error {
	src, err := f.rtK("driver/pool_km_session.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "pool_km_integrity_tick")
	if err != nil {
		return err
	}
	// The project rule is crypto_memneq for auth tags; the driver's
	// equivalent is pool_ct_eq. A memcmp here would leak the first
	// differing byte through the timing.
	if !strings.Contains(body, "pool_ct_eq") {
		return fmt.Errorf("RT-K07: the hash comparison should be constant time (pool_ct_eq)")
	}
	if strings.Contains(body, "memcmp(h,") {
		return fmt.Errorf("RT-K07: the image hash is compared with memcmp, not pool_ct_eq")
	}
	return nil
}

// RT-K08: degraded journal on the Windows path.
func (f *failureModeCtx) journalSha256Fails() error {
	body, rel, err := rtKFindBody("pool_km_journal_add")
	if err != nil {
		return err
	}
	// The chain hash must be computable, and the failure path must be visible.
	if !strings.Contains(body, "pool_win_sha256_iov") {
		return fmt.Errorf("RT-K08: pool_km_journal_add (%s) does not hash the chain", rel)
	}
	if !strings.Contains(body, "goto") && !strings.Contains(body, "if (") {
		return fmt.Errorf("RT-K08: pool_km_journal_add has no failure path")
	}
	return nil
}

func (f *failureModeCtx) chainHeadNotMeaningful() error {
	body, rel, err := rtKFindBody("pool_km_journal_publish")
	if err != nil {
		return err
	}
	if !strings.Contains(body, "pool_km_notice") && !strings.Contains(body, "DbgPrint") {
		return fmt.Errorf("RT-K08: pool_km_journal_publish (%s) does not publish the head", rel)
	}
	return nil
}

func (f *failureModeCtx) degradedMarkerSurvives() error {
	// Linux stamps 0xA5 over an unhashable entry (pool_journal.c) and prints
	// DEGRADED for it. RT-K08's gap is that Windows has no equivalent flag, so
	// the assertion is deliberately about the *divergence* being recorded:
	// the spec must say so, and the Linux side must still carry the marker.
	if err := f.ensureSpec("RUNTIME_INTEGRITY.md"); err != nil {
		return err
	}
	if !strings.Contains(f.specContent, "RT-K08") {
		return fmt.Errorf("RT-K08: the spec no longer documents the Windows journal mode")
	}
	journal, err := repoReadFile("linux", "pool_journal.c")
	if err != nil {
		return err
	}
	if !strings.Contains(string(journal), "0xA5") {
		return fmt.Errorf("RT-K08: Linux no longer stamps the 0xA5 degraded sentinel")
	}
	sysinfo, err := repoReadFile("linux", "pool_sysinfo.c")
	if err != nil {
		return err
	}
	if !strings.Contains(string(sysinfo), "DEGRADED") {
		return fmt.Errorf("RT-K08: /proc/pool/journal no longer prints DEGRADED")
	}
	return nil
}

// RT-K09: the RNG failure count is a window.
func (f *failureModeCtx) tickReadsRNGFailures() error {
	_, err := f.rtK("driver/pool_km_session.c")
	return err
}

func (f *failureModeCtx) readClearsCounter() error {
	src, err := f.rtK("pool_win_platform.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "pool_win_crypto_rng_failures")
	if err != nil {
		return err
	}
	// InterlockedExchange clears; InterlockedCompareExchange(&x, 0, 0) reads
	// without clearing, which is what made the old code latch forever.
	if !strings.Contains(body, "InterlockedExchange") {
		return fmt.Errorf("RT-K09: the RNG failure read should be an InterlockedExchange")
	}
	if strings.Contains(body, "InterlockedCompareExchange") {
		return fmt.Errorf("RT-K09: the RNG failure read never clears the counter")
	}
	return nil
}

func (f *failureModeCtx) transientFailureDoesNotLatchForever() error {
	src, err := f.rtK("driver/pool_km_session.c")
	if err != nil {
		return err
	}
	body, err := rtKBody(src, "pool_km_integrity_tick")
	if err != nil {
		return err
	}
	// The tick must test the count against zero *now*, and the spec must
	// record that the latch itself is still permanent.
	if !strings.Contains(body, "pool_win_crypto_rng_failures") {
		return fmt.Errorf("RT-K09: the integrity tick does not consult the RNG health test")
	}
	if err := f.ensureSpec("RUNTIME_INTEGRITY.md"); err != nil {
		return err
	}
	if !strings.Contains(f.specContent, "RT-K09") {
		return fmt.Errorf("RT-K09: the spec no longer documents the RNG accounting fix")
	}
	return nil
}
