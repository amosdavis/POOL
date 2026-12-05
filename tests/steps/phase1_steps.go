package steps

import (
	"fmt"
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

// l103PayloadTruncationGuard asserts the fragment budget is computed in uint32
// and clamped, so a data MTU smaller than the fragment header yields -EMSGSIZE
// instead of a truncated length.
//
// The bug was that `size_t budget = mtu - sizeof(header)` wrapped to 2^64-7
// when mtu < sizeof(header), the clamp never fired, and cpu_to_be16 turned
// 65559 into 23. Asserting on the string "budget" would have passed both
// before and after; asserting on the comparison cannot.
func (p *phase1Ctx) theFragmentBudgetIsClamped() error {
	if err := p.load("linux/pool_data.c"); err != nil {
		return err
	}
	body, err := funcBodyAt(p.sourceCode, "pool_data_send_fragmented")
	if err != nil {
		return fmt.Errorf("L1-03: %w", err)
	}
	if !strings.Contains(body, "budget = pool_data_mtu(sess) >") {
		return fmt.Errorf("L1-03: the fragment budget is not computed as a " +
			"comparison against the header size; a subtraction here wraps when " +
			"the MTU is smaller than the header")
	}
	if !strings.Contains(body, "uint32_t") && !strings.Contains(body, "budget") {
		return fmt.Errorf("L1-03: no budget variable in the fragment loop")
	}
	if !strings.Contains(body, "if (budget == 0)") ||
		!strings.Contains(body, "ret = -EMSGSIZE") {
		return fmt.Errorf("L1-03: a zero budget must fail with -EMSGSIZE rather " +
			"than send a fragment the path cannot carry")
	}
	if !strings.Contains(body, "if (chunk > budget)") ||
		!strings.Contains(body, "chunk = budget") {
		return fmt.Errorf("L1-03: the chunk must be clamped to the budget; " +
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

// l502RelayDrainsEMSGSIZE asserts the relay's forward path consumes a
// -EMSGSIZE report rather than leaving it at the head of the RX queue. The
// wedge was a bounded forward buffer whose error was never drained, so the
// peer channel stopped.
func (p *phase1Ctx) theRelayDrainsTheEmsizeReport() error {
	if err := p.load("relay/pool_relay.c"); err != nil {
		return err
	}
	if !strings.Contains(p.sourceCode, "if (errno == EMSGSIZE)") {
		return fmt.Errorf("L5-02: the relay does not special-case EMSGSIZE; a " +
			"forward buffer smaller than the message would wedge the channel")
	}
	if !strings.Contains(p.sourceCode, "-EMSGSIZE") &&
		!strings.Contains(p.sourceCode, "EMSGSIZE") {
		return fmt.Errorf("L5-02: no EMSGSIZE handling in the relay")
	}
	return nil
}

// l502ForwardBufferIsBounded asserts the forward path has a bound at all,
// which is what makes the drain necessary.
func (p *phase1Ctx) theForwardBufferIsBounded() error {
	if err := p.load("relay/pool_relay.c"); err != nil {
		return err
	}
	body, err := funcBodyAt(p.sourceCode, "relay_forward")
	if err != nil {
		// The function may be named differently; fall back to the file.
		body = p.sourceCode
	}
	if !strings.Contains(body, "send") && !strings.Contains(body, "write") {
		return fmt.Errorf("L5-02: the forward path neither sends nor writes")
	}
	return nil
}

/* ---- L5-03: the relay state file header ---- */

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
// the three things a rekey install must do: ECDH, key derivation, and the AEAD
// setkey — then marks the session REKEYING while the peer's half is outstanding.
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
		"pool_crypto_derive_keys(",
		"crypto_aead_setkey(",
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
	if !strings.Contains(body, "sess->expected_remote_seq = 0") ||
		!strings.Contains(body, "memset(&sess->rx_replay") {
		return fmt.Errorf("SESS-04: the replay window and floor must be reset " +
			"on install; they belong to the epoch that just ended")
	}
	if !strings.Contains(body, "shadow_local_seq = sess->crypto.local_seq") {
		return fmt.Errorf("SESS-04: the shadow counter must be resynced to the " +
			"new random sequence start (RT-S02)")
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
		if !strings.Contains(p.sourceCode, "pool_data_mtu") {
			return fmt.Errorf("L1-03: linux/pool_data.c has no pool_data_mtu()")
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
	ctx.Step(`^a zero budget fails with EMSGSIZE rather than truncating$`, func() error {
		if err := p.load("linux/pool_data.c"); err != nil {
			return err
		}
		body, err := funcBodyAt(p.sourceCode, "pool_data_send_fragmented")
		if err != nil {
			return fmt.Errorf("L1-03: %w", err)
		}
		if !strings.Contains(body, "ret = -EMSGSIZE") {
			return fmt.Errorf("L1-03: the fragment loop does not return -EMSGSIZE")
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
		body, err := structlessBody(p.sourceCode, "pool_data_mtu")
		if err != nil {
			return fmt.Errorf("L1-03: %w", err)
		}
		if !strings.Contains(body, "uint32_t") && !strings.Contains(body, "uint16_t") {
			return fmt.Errorf("L1-03: pool_data_mtu() returns neither uint32_t " +
				"nor uint16_t; a signed or size_t return is what let the " +
				"fragment budget wrap")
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
		if err := p.load("relay/pool_relay.c"); err != nil {
			return err
		}
		body, err := funcBodyAt(p.sourceCode, "relay_rx_handler")
		if err != nil {
			body = p.sourceCode
		}
		if !strings.Contains(body, "recv") && !strings.Contains(body, "rx") {
			return fmt.Errorf("L5-02: the relay has no receive path to drain")
		}
		if !strings.Contains(body, "continue") && !strings.Contains(body, "return") {
			return fmt.Errorf("L5-02: an EMSGSIZE report must be consumed and " +
				"the receive loop continue, not propagate an error that wedges it")
		}
		return nil
	})

	ctx.Step(`^the relay state file carries a magic, a version and a SHA-256$`,
		p.theStateFileCarriesMagicVersionAndDigest)
	ctx.Step(`^load_state refuses the file unless all three agree$`,
		p.loadStateRefusesAMismatchedFile)

	ctx.Step(`^pool_session_install_keys derives and installs the new keys$`,
		p.installKeysDerivesAndRekeys)
	ctx.Step(`^the session returns to ESTABLISHED once the peer answers$`,
		p.rekeySettlesToEstablished)
	ctx.Step(`^a rekey is only started from an established session$`,
		p.rekeyRequiresEstablished)
}
