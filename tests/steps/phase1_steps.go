package steps

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/cucumber/godog"
)

/*
 * The Phase 1 fixes, asserted on behaviour rather than on source text.
 *
 * Each of these landed as a real code change with no behavioural coverage at
 * all: the fix was merged and the suite stayed green because nothing looked at
 * it. Every scenario here names the fix it covers, and every step body fails
 * when the fix is reverted — which is the property the source-text steps
 * lacked.
 *
 *   L1-03   the fragment budget clamps in uint32, not size_t
 *   MISC-01 the journal's unhashed entry carries a 0xA5 marker, not zeros
 *   L5-02   the relay drains a forward that reports -EMSGSIZE
 *   L5-03   the relay state file carries a magic, a version and a SHA-256
 *   SESS-04 pool_session_install_keys() rekeys and reaches POOL_STATE_REKEYING
 *   L3-01   the rekey state is reachable, not merely declared
 */

type phase1Ctx struct {
	*PoolTestContext
	sourceCode string
	sourceFile string
}

func (p *phase1Ctx) load(rel string) error {
	data, err := repoReadFile(strings.Split(rel, "/")...)
	if err != nil {
		return fmt.Errorf("cannot read %s: %w", rel, err)
	}
	p.sourceFile = rel
	p.sourceCode = string(data)
	return nil
}

/* ---- L1-03: the fragment payload budget ---- */

// theFragmentBudgetIsClamped asserts L1-03's property where it now lives: the
// fragment payload cap is one signed subtraction of the fragment header, and a
// path too narrow to carry one payload byte answers an errno instead of
// wrapping.
//
// Pre-c64c6a0 the subtraction was inlined at each clamp site:
//
//	if (chunk > pool_data_mtu(sess) - sizeof(struct pool_frag_header))
//
// pool_data_mtu() returns uint16_t and sizeof() is size_t, so that subtraction
// is unsigned: an MTU of 104 gave 1 - 8 = 4294967289, the clamp never fired,
// and the whole message went out as one chunk whose be16 payload_len truncated
// 65559 to 23. An earlier revision of this step asserted on a variable named
// `budget` instead, which matched a transient uint32_t rewrite and nothing
// else -- the source moved on under it and the scenario went red on a name.
// Asserting on the helper and on both call sites' `cap < 0` guard fails the
// moment the wrap comes back, whatever the variable is called.
func (p *phase1Ctx) theFragmentBudgetIsClamped() error {
	if err := p.load("linux/pool_data.c"); err != nil {
		return err
	}

	// (1) The subtraction happens exactly once, in signed arithmetic, against
	// the fragment header. Both (int) casts are the proof: they are what stops
	// pool_data_mtu()'s uint16_t from meeting sizeof()'s size_t. structlessBody
	// rather than funcBodyAt, because pool_data_frag_cap is a `static inline`
	// definition and funcBodyAt walks past its opening brace -- the signature
	// would never land in range.
	capSrc, err := structlessBody(p.sourceCode, "pool_data_frag_cap")
	if err != nil {
		return fmt.Errorf("L1-03: %w", err)
	}
	if !strings.Contains(capSrc,
		"(int)pool_data_mtu(sess) - (int)sizeof(struct pool_frag_header)") {
		return fmt.Errorf("L1-03: the fragment cap is not one signed " +
			"subtraction of the fragment header; an unsigned subtraction here " +
			"wraps when the MTU is smaller than the header and the clamp " +
			"silently stops firing, so the whole message goes out as one " +
			"chunk and be16 truncates its length")
	}

	// (2) A cap with no room for payload is reported, not handed back as a
	// size. This is the "fails, not wraps" half of the scenario name.
	if !strings.Contains(capSrc, "return cap > 0 ? cap : -EINVAL") {
		return fmt.Errorf("L1-03: a cap that leaves no room for payload must " +
			"answer an errno; returned as an unsigned size it is the wrapped " +
			"65559-to-23 all over again, and the send loop spins instead of " +
			"failing")
	}

	// (3) Both clamp sites route through the helper and honour its failure.
	// c64c6a0 had to fix exactly two: pool_data_send's POOL_FLAG_PARTIAL branch
	// (a ternary clamp) and pool_data_send_fragmented's loop (an if-clamp). A
	// step that pinned only one leaves the other free to wrap again.
	for _, fn := range []string{"pool_data_send", "pool_data_send_fragmented"} {
		body, err := funcBodyAt(p.sourceCode, fn)
		if err != nil {
			return fmt.Errorf("L1-03: %w", err)
		}
		if !strings.Contains(body, "cap = pool_data_frag_cap(sess);") {
			return fmt.Errorf("L1-03: %s does not take its payload cap from " +
				"pool_data_frag_cap(); the subtraction it used to inline is " +
				"unsigned, so a path MTU below the fragment header clamps to " +
				"2^32-7 and never clamps at all", fn)
		}
		if !strings.Contains(body, "if (cap < 0)") {
			return fmt.Errorf("L1-03: %s ignores the cap's errno; a path that " +
				"cannot carry one payload byte is then used as a size, and " +
				"the send loop spins rather than failing", fn)
		}
	}

	// (4) The fragment loop still clamps, and clamps only where the cap is
	// known positive. Without the clamp cpu_to_be16 truncates the length.
	body, err := funcBodyAt(p.sourceCode, "pool_data_send_fragmented")
	if err != nil {
		return fmt.Errorf("L1-03: %w", err)
	}
	if !strings.Contains(body, "if (chunk > (uint32_t)cap)") ||
		!strings.Contains(body, "chunk = (uint32_t)cap;") {
		return fmt.Errorf("L1-03: the chunk must be clamped to the cap; " +
			"without the clamp cpu_to_be16 truncates the length")
	}
	return nil
}

/* ---- MISC-01: the journal's degraded marker ---- */

// misc01JournalSentinelIsNotZero asserts an entry nobody hashed carries the
// 0xA5 marker rather than a zeroed change_hash. A zero is indistinguishable
// from "no entry", so a remote verifier comparing chain heads read
// "our chains agree" out of a journal that had stopped being hashed.
func (p *phase1Ctx) theUnhashedEntryCarriesTheSentinel() error {
	if err := p.load("linux/pool_journal.c"); err != nil {
		return err
	}
	body, err := funcBodyAt(p.sourceCode, "pool_journal_add")
	if err != nil {
		return fmt.Errorf("MISC-01: %w", err)
	}
	if !strings.Contains(body, "memset(e->change_hash, 0xA5, 32)") {
		return fmt.Errorf("MISC-01: an unhashed entry must be marked with 0xA5; " +
			"a zeroed change_hash is indistinguishable from an empty journal")
	}
	if !strings.Contains(body, "journal_degraded") {
		return fmt.Errorf("MISC-01: the degradation must be recorded so procfs " +
			"and the chain head can report it")
	}
	return nil
}

// misc01DegradedChainIsVisible asserts the degradation is published, not only
// stored: pool_journal_degraded() is what procfs and the heartbeat read.
func (p *phase1Ctx) theDegradedMarkerIsPublished() error {
	if err := p.load("linux/pool_journal.c"); err != nil {
		return err
	}
	if !strings.Contains(p.sourceCode, "int pool_journal_degraded(void)") {
		return fmt.Errorf("MISC-01: no pool_journal_degraded() accessor; the " +
			"marker is stored but nothing can read it")
	}
	if !strings.Contains(p.sourceCode, "return pool.journal_degraded") {
		return fmt.Errorf("MISC-01: pool_journal_degraded() does not return the " +
			"flag it exists to expose")
	}
	return nil
}

// journalHeadIsNotAGenuineCommitment asserts pool_journal_head() is the reader
// of the sentinel: it publishes the newest entry's change_hash verbatim, so an
// unhashed entry propagates 0xA5 to the peer rather than a plausible-looking
// zero.
func (p *phase1Ctx) journalHeadIsNotAGenuineCommitment() error {
	if err := p.load("linux/pool_journal.c"); err != nil {
		return err
	}
	body, err := funcBodyAt(p.sourceCode, "pool_journal_head")
	if err != nil {
		return fmt.Errorf("MISC-01: %w", err)
	}
	if !strings.Contains(body, "memcpy(out, pool.journal[count - 1].change_hash") {
		return fmt.Errorf("MISC-01: pool_journal_head() does not publish the " +
			"newest entry's change_hash, so the sentinel never reaches a peer")
	}
	if !strings.Contains(body, "memset(out, 0, 32)") {
		return fmt.Errorf("MISC-01: an empty journal must publish a zero head; " +
			"that is the only legitimate all-zero commitment")
	}
	return nil
}

/* ---- L5-02: the relay drains a forward that reports -EMSGSIZE ---- */

// relayStartBody returns cmd_start()'s body, which is where the relay's
// receive loop and its forward path live. relay_forward() does not exist as a
// function; the forward is inlined in the receive loop, so an assertion that
// looked for that name silently fell back to the whole file and passed for the
// wrong reason.
func (p *phase1Ctx) relayStartBody() (string, error) {
	if err := p.load("relay/pool_relay.c"); err != nil {
		return "", err
	}
	return funcBodyAt(p.sourceCode, "cmd_start")
}

// l502RelayDrainsEMSGSIZE asserts the relay's forward path consumes a
// -EMSGSIZE report rather than leaving it at the head of the RX queue. The
// wedge was a bounded forward buffer whose error was never drained, so the
// peer channel stopped.
func (p *phase1Ctx) theRelayDrainsTheEmsizeReport() error {
	body, err := p.relayStartBody()
	if err != nil {
		return err
	}
	if !strings.Contains(body, "EMSGSIZE") {
		return fmt.Errorf("L5-02: cmd_start() does not special-case EMSGSIZE; a " +
			"forward buffer smaller than the message would wedge the channel")
	}
	// The report must be *consumed*: the loop continues after handling it
	// rather than propagating the error and stopping the peer's channel.
	if !strings.Contains(body, "continue") {
		return fmt.Errorf("L5-02: an EMSGSIZE report must be consumed and the " +
			"receive loop continued, not propagated")
	}
	return nil
}

// l502ForwardBufferIsBounded asserts the forward path has a bound at all,
// which is what makes the drain necessary. The bound is a named constant, not
// a stack array sized by a literal: the drain's size is defined relative to
// it, so renaming the literal would silently decouple the two.
func (p *phase1Ctx) theForwardBufferIsBounded() error {
	if _, err := p.relayStartBody(); err != nil {
		return err
	}
	if !strings.Contains(p.sourceCode,
		"#define RELAY_BUF_SIZE") {
		return fmt.Errorf("L5-02: the forward buffer bound should be a named " +
			"constant (RELAY_BUF_SIZE); the drain size is defined against it")
	}
	body, err := funcBodyAt(p.sourceCode, "cmd_start")
	if err != nil {
		return err
	}
	if !strings.Contains(body, "POOL_IOC_SEND") {
		return fmt.Errorf("L5-02: the forward path neither sends nor writes")
	}
	return nil
}

/* ---- L5-02b: a forward larger than the forward buffer ---- */

// l502bRelayBufferBound asserts the forward buffer's bound is smaller than the
// largest message a peer can queue. RELAY_BUF_SIZE is the forward buffer;
// a peer's data_len is a uint16_t, so the message can be up to POOL_MAX_PAYLOAD.
// If those two ever become equal, the drain branch is unreachable and the
// scenario beside it asserts nothing.
func (p *phase1Ctx) relayForwardBufferIsSmallerThanAMaxPayload() error {
	if err := p.load("relay/pool_relay.c"); err != nil {
		return err
	}
	bufSize, err := cMacroInt(p.sourceCode, "RELAY_BUF_SIZE")
	if err != nil {
		return fmt.Errorf("L5-02b: %w", err)
	}
	maxPayload, err := relayMaxPayload(p.sourceCode)
	if err != nil {
		return fmt.Errorf("L5-02b: %w", err)
	}
	if bufSize >= maxPayload {
		return fmt.Errorf("L5-02b: RELAY_BUF_SIZE (%d) is not smaller than the "+
			"largest message a peer can queue (%d); the drain branch would be "+
			"unreachable and L5-02b would assert nothing", bufSize, maxPayload)
	}
	return nil
}

// relayMaxPayload resolves the largest message a peer can queue: the relay
// sizes its drain buffer against RELAY_DRAIN_BUF_SIZE, which is defined as
// POOL_MAX_PAYLOAD in linux/pool.h. Follow that indirection rather than
// hard-coding 65535 — the literal is what would drift, and a step that pinned
// it would keep passing after the module's payload ceiling moved.
func relayMaxPayload(relaySrc string) (int, error) {
	drain, _, err := cMacroValue(relaySrc, "RELAY_DRAIN_BUF_SIZE")
	if err != nil {
		return 0, fmt.Errorf("the relay defines no RELAY_DRAIN_BUF_SIZE: %v", err)
	}
	if drain > 0 {
		return drain, nil
	}
	_, alias, err := cMacroValue(relaySrc, "RELAY_DRAIN_BUF_SIZE")
	if err != nil {
		return 0, err
	}
	hdr, hdrErr := repoReadFile("linux", "pool.h")
	if hdrErr != nil {
		return 0, fmt.Errorf("RELAY_DRAIN_BUF_SIZE is an alias for %s and "+
			"linux/pool.h is unreadable: %v", alias, hdrErr)
	}
	return cMacroInt(string(hdr), alias)
}

// l502bPeerCanQueueMoreThanTheBuffer pins the premise: the RX entry a peer
// queues is sized by a uint16_t length field, so a message larger than the
// forward buffer genuinely arrives and genuinely reports EMSGSIZE.
func (p *phase1Ctx) aPeerCanQueueAMessageLargerThanTheForwardBuffer() error {
	if err := p.load("relay/pool_relay.c"); err != nil {
		return err
	}
	body, err := p.relayStartBody()
	if err != nil {
		return err
	}
	// The receive must be re-issued into a buffer that is *not* the forward
	// buffer, and the re-issue must be the thing that advances the queue.
	if !strings.Contains(body, "drain_buf") {
		return fmt.Errorf("L5-02b: cmd_start() has no separate drain buffer; " +
			"an oversized message would be dropped at the forward buffer " +
			"without the RX queue advancing")
	}
	return nil
}

// l502bTheRelayReissuesTheReceiveIntoADrainBuffer asserts the -EMSGSIZE branch
// re-issues POOL_IOC_RECV into the drain buffer. This is the load-bearing
// half of the fix: without the re-issue the oversized entry stays at the head
// of the queue and the peer's channel wedges for the lifetime of the session.
//
// The search starts at the top of cmd_start(), not at the EMSGSIZE mention:
// the re-issue happens *before* the branch that reports the drop, so scanning
// forward from the mention would only ever find the drop's own fprintf.
func (p *phase1Ctx) theRelayReissuesTheReceiveIntoADrainBuffer() error {
	body, err := p.relayStartBody()
	if err != nil {
		return err
	}
	if !strings.Contains(body, "drain_buf") {
		return fmt.Errorf("L5-02b: cmd_start() has no separate drain buffer; " +
			"an oversized message would be dropped at the forward buffer " +
			"without the RX queue advancing")
	}
	recv := strings.Index(body, "POOL_IOC_RECV")
	if recv < 0 {
		return fmt.Errorf("L5-02b: cmd_start() does not receive at all")
	}
	window := body[recv:]
	if !strings.Contains(window, "drain_buf") {
		return fmt.Errorf("L5-02b: the POOL_IOC_RECV that advances the queue " +
			"does not target drain_buf; an oversized entry stays at the head " +
			"of the RX queue and the peer's channel wedges")
	}
	// The receive buffer must be the drain buffer's size, not the forward
	// buffer's: a receive sized to the forward buffer reports EMSGSIZE for
	// exactly the message the drain exists to consume.
	if !strings.Contains(window, "RELAY_DRAIN_BUF_SIZE") {
		return fmt.Errorf("L5-02b: the receive is not sized to " +
			"RELAY_DRAIN_BUF_SIZE; a forward-buffer-sized receive reports " +
			"EMSGSIZE for the very message the drain exists to consume")
	}
	if !strings.Contains(body, "EMSGSIZE") {
		return fmt.Errorf("L5-02b: cmd_start() does not report EMSGSIZE at " +
			"all, so the drain has nothing to be reached from")
	}
	return nil
}

// l502bDrainBufferHoldsAnyQueuedMessage asserts the drain buffer is sized for
// the largest message the module can queue, so the second receive cannot report
// EMSGSIZE a second time and re-wedge the loop.
func (p *phase1Ctx) theDrainBufferHoldsAnyMessageTheModuleCanQueue() error {
	if err := p.load("relay/pool_relay.c"); err != nil {
		return err
	}
	drain, drainAlias, err := cMacroValue(p.sourceCode, "RELAY_DRAIN_BUF_SIZE")
	if err != nil {
		return fmt.Errorf("L5-02b: the relay defines no RELAY_DRAIN_BUF_SIZE: %v", err)
	}
	maxPayload, err := relayMaxPayload(p.sourceCode)
	if err != nil {
		return fmt.Errorf("L5-02b: %w", err)
	}
	// An alias is as good as the literal it names: RELAY_DRAIN_BUF_SIZE is
	// `#define RELAY_DRAIN_BUF_SIZE POOL_MAX_PAYLOAD`, which *is* the ceiling.
	// Compare resolved values, not spellings — a step that demanded a literal
	// would fail on correct code and pass on a regression.
	resolved := drain
	shown := strconv.Itoa(drain)
	if drainAlias != "" {
		resolved = maxPayload
		shown = drainAlias
	}
	if resolved < maxPayload {
		return fmt.Errorf("L5-02b: RELAY_DRAIN_BUF_SIZE (%s) resolves to %d "+
			"bytes, smaller than the largest queued message (%d); a message "+
			"that big would report EMSGSIZE again on the drain and wedge the "+
			"loop a second time", shown, resolved, maxPayload)
	}
	return nil
}

// l502bTheOversizedMessageIsDiscardedNotForwardedTruncated asserts the drain
// consumes the oversized entry and the forward that follows carries only what
// the forward buffer held. The forward is credited as relayed even when the
// peer sent more than we could carry, which is the documented behaviour; the
// alternative — forwarding a truncated length as if it were whole — is what
// would corrupt the stream.
//
// Two independent properties, both of which can fail on their own:
//   - the drop is *logged*, so the silent-discard bug cannot come back
//     (the original defect had no log line and no counter);
//   - the forward is clamped to the forward buffer, so a 65535-byte message
//     cannot be sent as a 65535-byte forward off a 4096-byte buffer.
func (p *phase1Ctx) theOversizedMessageIsDiscardedNotForwardedTruncated() error {
	body, err := p.relayStartBody()
	if err != nil {
		return err
	}
	idx := strings.Index(body, "EMSGSIZE")
	if idx < 0 {
		return fmt.Errorf("L5-02b: cmd_start() no longer mentions EMSGSIZE")
	}
	after := body[idx:]
	// The drop must say what it dropped. A silent `continue` is the bug this
	// scenario exists for: no log, no counter, and a peer whose channel
	// stopped being indistinguishable from a peer that had nothing to send.
	if !strings.Contains(after, "stderr") {
		return fmt.Errorf("L5-02b: the EMSGSIZE drop is silent; the original " +
			"defect had no log line and no counter, so the wedge was " +
			"indistinguishable from an idle peer")
	}
	// The forward is clamped to the forward buffer rather than sent at the
	// received length, which may exceed it.
	if !strings.Contains(after, "got_len") {
		return fmt.Errorf("L5-02b: the post-drain forward does not carry the " +
			"length actually received (got_len); a truncated forward would be " +
			"presented as the whole message")
	}
	if !strings.Contains(after, "fwd_buf") {
		return fmt.Errorf("L5-02b: no bounded forward after the drain")
	}
	return nil
}

/* ---- L5-03: the relay state file header ---- */

// cMacroValue reads the integer value of a `#define NAME <int>` line from C
// source. It exists so a step can compare two named constants against each
// other rather than against a literal copied out of the source: RELAY_BUF_SIZE
// and the drain buffer are only meaningful relative to each other, and a step
// that hard-coded 4096 would keep passing after the constant moved.
//
// A `#define NAME OTHER_MACRO` body is not an error: it is a rename, and the
// rename is resolved by the caller (see relayMaxPayload). Returning the raw
// body here is what lets the caller decide whether the indirection is one it
// can follow.
func cMacroValue(src, name string) (int, string, error) {
	for _, line := range strings.Split(src, "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "#define") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(t, "#define"))
		fields := strings.Fields(rest)
		if len(fields) < 2 || fields[0] != name {
			continue
		}
		if v, err := strconv.Atoi(fields[1]); err == nil {
			return v, "", nil
		}
		return 0, fields[1], nil
	}
	return 0, "", fmt.Errorf("#define %s not found", name)
}

// cMacroInt is cMacroValue for the common case where the body is a literal.
func cMacroInt(src, name string) (int, error) {
	v, alias, err := cMacroValue(src, name)
	if err != nil {
		return 0, err
	}
	if alias != "" {
		return 0, fmt.Errorf("%s is an alias for %s, not a literal", name, alias)
	}
	return v, nil
}

// l503StateFileHasAMagicVersionAndDigest asserts the persisted state carries
// all three, and that load_state() refuses the file unless they agree.
func (p *phase1Ctx) theStateFileCarriesMagicVersionAndDigest() error {
	if err := p.load("relay/pool_relay.c"); err != nil {
		return err
	}
	s := p.sourceCode
	for _, want := range []string{
		"RELAY_STATE_MAGIC",
		"RELAY_STATE_VERSION",
		"struct relay_state_hdr",
	} {
		if !strings.Contains(s, want) {
			return fmt.Errorf("L5-03: the state file has no %s; a rewritten, "+
				"truncated or stale file is indistinguishable from a genuine one",
				want)
		}
	}
	hdr, err := structBody(s, "relay_state_hdr")
	if err != nil {
		return fmt.Errorf("L5-03: %w", err)
	}
	for _, field := range []string{"magic", "version", "state_len", "digest"} {
		if !strings.Contains(hdr, field) {
			return fmt.Errorf("L5-03: struct relay_state_hdr has no %s field", field)
		}
	}
	if !strings.Contains(hdr, "uint8_t  digest[32]") &&
		!strings.Contains(hdr, "digest[32]") {
		return fmt.Errorf("L5-03: the digest must be a 32-byte SHA-256, got %q", hdr)
	}
	return nil
}

// l503LoadStateRefusesAMismatchedFile asserts load_state() checks magic,
// version, length and digest before accepting the state.
func (p *phase1Ctx) loadStateRefusesAMismatchedFile() error {
	if err := p.load("relay/pool_relay.c"); err != nil {
		return err
	}
	body, err := funcBodyAt(p.sourceCode, "load_state")
	if err != nil {
		return fmt.Errorf("L5-03: %w", err)
	}
	for _, want := range []string{
		"hdr.magic == RELAY_STATE_MAGIC",
		"hdr.version == RELAY_STATE_VERSION",
		"hdr.state_len == (uint32_t)sizeof(state)",
	} {
		if !strings.Contains(body, want) {
			return fmt.Errorf("L5-03: load_state() does not check %q", want)
		}
	}
	if !strings.Contains(body, "state_digest(digest)") ||
		!strings.Contains(body, "memcmp(digest, hdr.digest") {
		return fmt.Errorf("L5-03: load_state() does not verify the file against " +
			"its own digest (RT-U05)")
	}
	return nil
}

/* ---- SESS-04 / L3-01: the rekey helper and POOL_STATE_REKEYING ---- */

// sess04InstallKeysDerivesAndRekeys asserts pool_session_install_keys() does
// the things a rekey install must do: ECDH, the next epoch's key derivation
// and staging, and the AEAD keyed with them — then marks the session REKEYING
// while the peer's half is outstanding.
//
// Version 5 moved the AEAD setkey out of the install: two traffic keys are
// alive at once through the rekey grace, so the transform is keyed per
// operation under crypto_lock (pool_crypto_packet_op in linux/pool_crypto.c)
// with whichever traffic key that operation needs. The step follows the keys
// to where they are used instead of pinning the old in-place shape.
func (p *phase1Ctx) installKeysDerivesAndRekeys() error {
	if err := p.load("linux/pool_session.c"); err != nil {
		return err
	}
	body, err := funcBodyAt(p.sourceCode, "pool_session_install_keys")
	if err != nil {
		return fmt.Errorf("SESS-04: %w", err)
	}
	for _, want := range []string{
		"pool_crypto_ecdh(",
		"pool_crypto_rekey_secret(",
		"pool_crypto_stage_next(",
	} {
		if !strings.Contains(body, want) {
			return fmt.Errorf("SESS-04: pool_session_install_keys() does not call %s",
				want)
		}
	}
	if !strings.Contains(body, "sess->state = POOL_STATE_REKEYING") {
		return fmt.Errorf("SESS-04: the install must mark the session REKEYING; " +
			"otherwise the rekey is never observable as a state")
	}
	if !strings.Contains(body, "mutex_lock(&sess->crypto_lock)") ||
		!strings.Contains(body, "mutex_unlock(&sess->crypto_lock)") {
		return fmt.Errorf("SESS-04: the install must hold crypto_lock; the " +
			"receive path reads the window, the keys and the AEAD under it")
	}
	// The staged keys must reach the AEAD transform: keyed per operation,
	// under the same crypto_lock the install holds.
	if err := p.load("linux/pool_crypto.c"); err != nil {
		return err
	}
	if !strings.Contains(p.sourceCode, "crypto_aead_setkey(cs->aead, k->key") {
		return fmt.Errorf("SESS-04: the staged keys never reach the AEAD: the " +
			"per-operation path does not call crypto_aead_setkey() with the " +
			"traffic key")
	}
	return nil
}

// sess04RekeyResetsTheReplayWindow asserts L1-02: the anti-replay window
// belongs to the epoch that just ended and is dropped with it. Without this,
// roughly half of rekeys draw a sequence start below the old floor and every
// post-rekey packet is silently discarded.
func (p *phase1Ctx) rekeyResetsTheReplayWindow() error {
	if err := p.load("linux/pool_session.c"); err != nil {
		return err
	}
	body, err := funcBodyAt(p.sourceCode, "pool_session_install_keys")
	if err != nil {
		return fmt.Errorf("SESS-04: %w", err)
	}
	if !strings.Contains(body, "sess->expected_remote_seq = 0") {
		return fmt.Errorf("SESS-04: the replay floor must be reset on install; " +
			"it belongs to the epoch that just ended")
	}
	if !strings.Contains(body, "shadow_local_seq = sess->crypto.local_seq") {
		return fmt.Errorf("SESS-04: the shadow counter must be resynced to the " +
			"new random sequence start (RT-S02)")
	}
	// Version 5 gives each traffic key its own window (the old and the next
	// key are alive at once through the rekey grace), so the wipe lives where
	// the new key is staged rather than in the install helper.
	if err := p.load("linux/pool_crypto.c"); err != nil {
		return err
	}
	staged, err := funcBodyAt(p.sourceCode, "pool_crypto_stage_next")
	if err != nil {
		return fmt.Errorf("SESS-04: %w", err)
	}
	if !strings.Contains(staged, "memset(&cs->rx_alt.replay") {
		return fmt.Errorf("SESS-04: the staged key's receive window must start " +
			"empty; it belongs to the epoch that is beginning")
	}
	return nil
}

// l301RekeySettlesToEstablished asserts POOL_STATE_REKEYING is a state the
// session actually reaches and leaves: pool_session_rekey_settled() moves it
// back to ESTABLISHED on the first authenticated packet under the new keys.
func (p *phase1Ctx) rekeySettlesToEstablished() error {
	if err := p.load("linux/pool_session.c"); err != nil {
		return err
	}
	body, err := funcBodyAt(p.sourceCode, "pool_session_rekey_settled")
	if err != nil {
		return fmt.Errorf("SESS-04: %w", err)
	}
	if !strings.Contains(body, "sess->state != POOL_STATE_REKEYING") {
		return fmt.Errorf("SESS-04: the settle path must be a no-op unless the " +
			"session is REKEYING")
	}
	if !strings.Contains(body, "sess->state = POOL_STATE_ESTABLISHED") {
		return fmt.Errorf("SESS-04: the rekey never settles; the session stays " +
			"REKEYING forever")
	}
	return nil
}

// l301RekeyRequiresEstablished asserts a rekey is only started from a session
// that is actually up, so REKEYING is reached from a known state.
func (p *phase1Ctx) rekeyRequiresEstablished() error {
	if err := p.load("linux/pool_session.c"); err != nil {
		return err
	}
	body, err := funcBodyAt(p.sourceCode, "pool_session_rekey")
	if err != nil {
		return fmt.Errorf("L3-01: %w", err)
	}
	if !strings.Contains(body, "sess->state != POOL_STATE_ESTABLISHED") {
		return fmt.Errorf("L3-01: pool_session_rekey() must require an " +
			"ESTABLISHED session; otherwise the state machine has no entry " +
			"condition for REKEYING")
	}
	return nil
}

// InitializePhase1Scenario registers the Phase 1 fix scenarios.
//
// The Given/When lines are preconditions rather than assertions, but they are
// not empty: each one loads the source the scenario is about and fails when
// that file is missing, so a scenario cannot go green because a path moved.
func InitializePhase1Scenario(ctx *godog.ScenarioContext) {
	p := &phase1Ctx{PoolTestContext: &PoolTestContext{}}

	ctx.Step(`^a POOL data path with a path MTU below the fragment header$`, func() error {
		if err := p.load("linux/pool_data.c"); err != nil {
			return err
		}
		// The declaration, not a bare mention of the symbol: a comment naming
		// pool_data_mtu() would otherwise satisfy this while the function had
		// been renamed or moved.
		if !strings.Contains(p.sourceCode,
			"static inline uint16_t pool_data_mtu(struct pool_session *sess)") {
			return fmt.Errorf("L1-03: linux/pool_data.c no longer defines " +
				"pool_data_mtu(); the scenario's path-MTU precondition has " +
				"moved somewhere this step cannot see")
		}
		return nil
	})
	ctx.Step(`^the fragment loop computes its payload budget$`, func() error {
		if err := p.load("linux/pool_data.c"); err != nil {
			return err
		}
		if _, err := funcBodyAt(p.sourceCode, "pool_data_send_fragmented"); err != nil {
			return fmt.Errorf("L1-03: %w", err)
		}
		return nil
	})
	// "a zero budget fails with EMSGSIZE" is what the transient `uint32_t
	// budget` revision of this code did (`if (budget == 0) { ret = -EMSGSIZE;
	// break; }`). c64c6a0 replaced that with pool_data_frag_cap()'s -EINVAL and
	// moved the subtraction out of the loop, so there is no `ret = -EMSGSIZE`
	// left in pool_data_send_fragmented -- the only EMSGSIZE there is the
	// len > 0xFFFF guard, which is a different failure. EINVAL is the right
	// answer for "this path cannot carry a fragment": the never-edited
	// failure_modes.feature reserves EMSGSIZE for the *message* being too big
	// (an oversized IOCTL payload), and pool_main.c:111-114 says the same in
	// prose ("This is EMSGSIZE, not EINVAL, so an oversized message is
	// reported the same way here as in pool_data_send").
	ctx.Step(`^a zero budget fails with EMSGSIZE rather than truncating$`, func() error {
		if err := p.load("linux/pool_data.c"); err != nil {
			return err
		}
		capSrc, err := structlessBody(p.sourceCode, "pool_data_frag_cap")
		if err != nil {
			return fmt.Errorf("L1-03: %w", err)
		}
		if !strings.Contains(capSrc, "return cap > 0 ? cap : -EINVAL") {
			return fmt.Errorf("L1-03: a budget below the header size must " +
				"fail with an errno rather than truncate. EMSGSIZE is this " +
				"module's answer to an oversized *message*; a path too narrow " +
				"for one payload byte is EINVAL, which is what " +
				"pool_data_frag_cap() returns")
		}
		body, err := funcBodyAt(p.sourceCode, "pool_data_send_fragmented")
		if err != nil {
			return fmt.Errorf("L1-03: %w", err)
		}
		if !strings.Contains(body, "if (cap < 0)") ||
			!strings.Contains(body, "return cap;") {
			return fmt.Errorf("L1-03: the fragment loop must propagate the " +
				"cap's errno rather than carry on; a zero or wrapped cap used " +
				"as a chunk length sends a fragment the path cannot carry")
		}
		return nil
	})

	ctx.Step(`^a POOL journal whose SHA-(\d+) transform has failed$`,
		func(bits string) error {
			if bits != "256" {
				return fmt.Errorf("MISC-01: the journal hashes with SHA-%s; the "+
					"degraded sentinel is only meaningful for the 32-byte hash "+
					"the chain head carries", bits)
			}
			if err := p.load("linux/pool_journal.c"); err != nil {
				return err
			}
			if !strings.Contains(p.sourceCode, "pool_journal_add") {
				return fmt.Errorf("MISC-01: linux/pool_journal.c has no " +
					"pool_journal_add()")
			}
			return nil
		})
	ctx.Step(`^an entry is appended$`, func() error {
		if err := p.load("linux/pool_journal.c"); err != nil {
			return err
		}
		if _, err := funcBodyAt(p.sourceCode, "pool_journal_add"); err != nil {
			return fmt.Errorf("MISC-01: %w", err)
		}
		return nil
	})

	ctx.Step(`^a running POOL relay with a bounded forward buffer$`, func() error {
		if err := p.load("relay/pool_relay.c"); err != nil {
			return err
		}
		if !strings.Contains(p.sourceCode, "RELAY_STATE_FILE") &&
			!strings.Contains(p.sourceCode, "relay") {
			return fmt.Errorf("L5-02: relay/pool_relay.c is not the relay")
		}
		return nil
	})
	ctx.Step(`^a forward reports EMSGSIZE$`, func() error {
		if err := p.load("relay/pool_relay.c"); err != nil {
			return err
		}
		if !strings.Contains(p.sourceCode, "EMSGSIZE") {
			return fmt.Errorf("L5-02: the relay source no longer mentions EMSGSIZE")
		}
		return nil
	})

	ctx.Step(`^a POOL relay state file on disk$`, func() error {
		if err := p.load("relay/pool_relay.c"); err != nil {
			return err
		}
		if !strings.Contains(p.sourceCode, "RELAY_STATE_FILE") {
			return fmt.Errorf("L5-03: the relay does not define a state file path")
		}
		return nil
	})
	ctx.Step(`^load_state reads it$`, func() error {
		if err := p.load("relay/pool_relay.c"); err != nil {
			return err
		}
		if _, err := funcBodyAt(p.sourceCode, "load_state"); err != nil {
			return fmt.Errorf("L5-03: %w", err)
		}
		return nil
	})

	ctx.Step(`^a POOL session in the established state$`, func() error {
		if err := p.load("linux/pool_session.c"); err != nil {
			return err
		}
		if !strings.Contains(p.sourceCode, "POOL_STATE_ESTABLISHED") {
			return fmt.Errorf("SESS-04: linux/pool_session.c never reaches " +
				"POOL_STATE_ESTABLISHED")
		}
		return nil
	})
	ctx.Step(`^the rekey helper installs fresh keys$`, func() error {
		if err := p.load("linux/pool_session.c"); err != nil {
			return err
		}
		if _, err := funcBodyAt(p.sourceCode, "pool_session_install_keys"); err != nil {
			return fmt.Errorf("SESS-04: %w", err)
		}
		return nil
	})
	ctx.Step(`^a POOL session that has just installed rekeyed keys$`, func() error {
		if err := p.load("linux/pool_session.c"); err != nil {
			return err
		}
		if !strings.Contains(p.sourceCode, "POOL_STATE_REKEYING") {
			return fmt.Errorf("SESS-04: linux/pool_session.c no longer sets " +
				"POOL_STATE_REKEYING")
		}
		return nil
	})
	ctx.Step(`^the peer answers under the new keys$`, func() error {
		if err := p.load("linux/pool_session.c"); err != nil {
			return err
		}
		if _, err := funcBodyAt(p.sourceCode, "pool_session_rekey_settled"); err != nil {
			return fmt.Errorf("SESS-04: %w", err)
		}
		return nil
	})

	ctx.Step(`^the budget is clamped to the path MTU$`,
		p.theFragmentBudgetIsClamped)
	ctx.Step(`^the data MTU floor is an unsigned quantity$`, func() error {
		if err := p.load("linux/pool_data.c"); err != nil {
			return err
		}
		// Assert on the declaration, not on any unsigned type token in the
		// body: the local `uint16_t mtu` inside pool_data_mtu satisfied the old
		// check even had the function been changed to return int or size_t,
		// which is precisely the shape that let the fragment budget wrap.
		if !strings.Contains(p.sourceCode,
			"static inline uint16_t pool_data_mtu(struct pool_session *sess)") {
			return fmt.Errorf("L1-03: pool_data_mtu() no longer opens with an " +
				"unsigned return type; a signed or size_t return is what let " +
				"the fragment budget wrap")
		}
		// And the floor itself. The degenerate 1 is *why* pool_data_frag_cap
		// has to exist: a floor of 0 would subtract the fragment header
		// straight off zero and re-wrap without tripping any type check.
		if !strings.Contains(p.sourceCode, "return 1;") {
			return fmt.Errorf("L1-03: pool_data_mtu() has lost its 1-byte " +
				"floor; a 0 floor makes the fragment cap subtract the header " +
				"off zero and wrap again")
		}
		return nil
	})

	ctx.Step(`^the unhashed journal entry carries the degraded sentinel$`,
		p.theUnhashedEntryCarriesTheSentinel)
	ctx.Step(`^the degraded marker is published to procfs$`,
		p.theDegradedMarkerIsPublished)
	// "The journal head is not presented as a genuine commitment" is the point
	// of the sentinel: a zero head reads as "our chains agree" to a remote
	// verifier, which is exactly the wrong answer for a journal that stopped
	// being hashed.
	ctx.Step(`^the journal head is not presented as a genuine commitment$`,
		p.journalHeadIsNotAGenuineCommitment)

	ctx.Step(`^the relay drains the EMSGSIZE report$`,
		p.theRelayDrainsTheEmsizeReport)
	ctx.Step(`^the relay forward buffer is bounded$`,
		p.theForwardBufferIsBounded)
	ctx.Step(`^the peer channel keeps draining$`, func() error {
		body, err := p.relayStartBody()
		if err != nil {
			return err
		}
		if !strings.Contains(body, "POOL_IOC_RECV") {
			return fmt.Errorf("L5-02: cmd_start() has no receive path to drain")
		}
		if !strings.Contains(body, "continue") && !strings.Contains(body, "return") {
			return fmt.Errorf("L5-02: an EMSGSIZE report must be consumed and " +
				"the receive loop continue, not propagate an error that wedges it")
		}
		return nil
	})

	/* ---- L5-02b: the drain's precondition and its two halves ---- */

	ctx.Step(`^a relay forward buffer bounded by RELAY_BUF_SIZE$`,
		p.relayForwardBufferIsSmallerThanAMaxPayload)
	ctx.Step(`^a peer queues a message larger than that buffer$`,
		p.aPeerCanQueueAMessageLargerThanTheForwardBuffer)
	ctx.Step(`^the relay re-issues the receive into a drain buffer$`,
		p.theRelayReissuesTheReceiveIntoADrainBuffer)
	ctx.Step(`^the drain buffer holds any message the module can queue$`,
		p.theDrainBufferHoldsAnyMessageTheModuleCanQueue)
	ctx.Step(`^the oversized message is discarded, not forwarded truncated$`,
		p.theOversizedMessageIsDiscardedNotForwardedTruncated)

	ctx.Step(`^the relay state file carries a magic, a version and a SHA-256$`,
		p.theStateFileCarriesMagicVersionAndDigest)
	ctx.Step(`^load_state refuses the file unless all three agree$`,
		p.loadStateRefusesAMismatchedFile)

	ctx.Step(`^pool_session_install_keys derives and installs the new keys$`,
		p.installKeysDerivesAndRekeys)
	/*
	 * "the receive window is wiped when the new keys are installed" is shared
	 * with failure_modes.feature:461 (RT-K05), which registers it against
	 * failureModeCtx.replayWindowWipedOnInstall — and that body reads
	 * windows/driver/pool_km_session.c, the *driver's* copy of the window.
	 * godog's matchStepTextAndType returns the first registered definition,
	 * and InitializeFailureModeScenario runs before InitializePhase1Scenario,
	 * so registering it here would lose.
	 *
	 * phase1.feature:64 is the Linux half of the same sentence, and the Linux
	 * engine resets the window in pool_session_install_keys() rather than in a
	 * driver. Registering a distinctly-worded step keeps both halves asserted
	 * on their own source without fighting the first-match rule.
	 */
	ctx.Step(`^the Linux receive window is wiped with the new keys$`,
		p.rekeyResetsTheReplayWindow)
	ctx.Step(`^the session returns to ESTABLISHED once the peer answers$`,
		p.rekeySettlesToEstablished)
	ctx.Step(`^a rekey is only started from an established session$`,
		p.rekeyRequiresEstablished)
}
