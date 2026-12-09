# ADR-0001 — Fixed cipher suite, no negotiation; fail hard

- **Status:** Accepted
- **Date:** 2026-12-08
- **Concerns:** C-01, C-04 (from ../stakeholders.md)
- **Deciders:** Drake Davis

## Context

Three constraints in this repository force a single answer to "how does a POOL
endpoint choose its algorithms?".

1. **Two of the three engines cannot negotiate at runtime.** `pool.ko` links
   the kernel crypto API, and the primitives are resolved at
   `pool_crypto_init()` (`linux/pool_crypto.c:262` calls
   `pool_crypto_selftest_hmac()` first); a primitive that is absent makes
   `pool_crypto_init()` return `-EACCES` (`linux/pool_crypto.c:106`, `:148`,
   `:153`, `:217`, `:234`) and module load fails from
   `pool_main.c:673`. `pool.sys` resolves its primitives through CNG at
   `DriverEntry`, not per session. There is no per-connection algorithm
   selection point in either engine, so negotiation would be new machinery in
   the two places it is most expensive.
2. **The security playbook assumes one suite.** `spec/SECURITY.md:46-48`
   classifies a vulnerability by "Crypto primitive affected" and presumes
   X25519, ChaCha20-Poly1305 and HMAC-SHA256 Critical "because POOL has no
   algorithm fallback and all sessions use the same fixed crypto suite". A
   fallback would make that severity rule conditional on which branch a
   packet took.
3. **The prior art says negotiation is where transports stall.**
   `spec/SECURITY.md:533-536` records that the fixed-suite decision was made
   "after studying 18 failed transport protocols (documented in
   `spec/STALLED_PROTOCOLS.md`), many of which were hindered by negotiation
   complexity, incompatible implementations, and deployment friction".

The suite is named in one place and nowhere else:
`common/pool_crypto_policy.h:38-44` (`POOL_POLICY_KEX_ALG` X25519,
`POOL_POLICY_AEAD_ALG` ChaCha20-Poly1305, `POOL_POLICY_AUTH_ALG` HMAC-SHA256,
`POOL_POLICY_KDF_ALG` HKDF-SHA256, `POOL_POLICY_SIG_ALG` Ed25519), with the
contract macros `POOL_POLICY_NO_NEGOTIATION` at `:55` and
`POOL_POLICY_FAIL_HARD` at `:62`.

## Decision

Ship exactly one cipher suite per protocol version. Name it in
`common/pool_crypto_policy.h` and change nothing else.

- Add no cipher fallback and no algorithm negotiation to a version.
- Fail hard when a primitive is unavailable: adapters translate the missing
  primitive into `-EACCES` / `-ENODEV` at init, and the module refuses to load.
- Evolve by adding a **protocol version**, not an option: the 4-bit version
  field in the packet header allows 15 versions, each with its own fixed suite
  (`spec/SECURITY.md:538-542`). `POOL_VERSION` is 4 and `POOL_VERSION_PQC` is
  3 (`common/pool_proto.h:26-27`).
- Put cross-version interop in `pool_bridge`, which selects the outbound
  version with `--pool-version N` (`bridge/pool_bridge.c:630`), rather than in
  the endpoint. A peer on another version is refused with `VERSION_MISMATCH`
  and no session is created
  (`tests/features/kernel_module.feature:194-198`).

## Consequences

**Cheaper:**

- One code path per primitive. RT-X01's failure mode — "a component or platform
  adapter that re-implements a crypto primitive instead of routing through
  `pool_crypto.c` … quietly creating a second crypto path"
  (`spec/RUNTIME_INTEGRITY.md:524-541`) — has no room to start, because there
  is only ever one primitive to reach.
- One severity rule in `spec/SECURITY.md` instead of one per algorithm pair.
- A responder without a KEM key refuses v3 with `VERSION_MISMATCH` and still
  serves v2 clients (`spec/PROTOCOL.md:145-146`), so the failure is visible at
  the handshake rather than in a downgrade.

**More expensive:**

- A node whose kernel lacks a primitive is down, not degraded. That is the
  decision, but it is a real availability cost: `pool.ko` will not load.
- Every crypto change is a version change plus a bridge change. Adding
  ML-KEM-768 did not give an endpoint a second option; it gave the bridge
  something to bridge *to* (`spec/SECURITY.md:412-416`).
- Post-quantum protection cannot be stripped by negotiation, so the downgrade
  rule of P13 has nothing to check: "the version is checked, not agreed"
  (`spec/PROTOCOL.md:616-623`). The rule stays in the spec as a rule about the
  *recorded* high-water mark, which no implementation keeps.

**A future maintainer must now:**

- Add a suite only by defining a new `POOL_VERSION`, not by widening an
  existing one.
- Keep `common/pool_crypto_policy.h` in sync with `spec/PROTOCOL.md` §4 and
  `.github/copilot-instructions.md:15-26`, which state the same rule to the
  reader and to the agent respectively. Three statements of one rule drift;
  `spec/PROTOCOL.md:616` already cites the header by line number.
- Not "helpfully" add a fallback in a platform adapter. The header says so at
  `common/pool_crypto_policy.h:50-56`, and RT-X01's linter catches the
  structural form of the violation.

## Alternatives rejected

- **Status quo — negotiate algorithms in the handshake.** Rejected because
  neither engine has a selection point: the Linux kernel resolves primitives
  at `pool_crypto_init()` and refuses to load without them
  (`linux/pool_crypto.c:262`, `linux/pool_main.c:673`), and `pool.sys` does the
  same through CNG at `DriverEntry`. A negotiated suite would need a second
  code path per primitive in exactly the two files that already carry the most
  failure modes (`windows/driver/pool_km_session.c` is 3,454 lines,
  `spec/RUNTIME_INTEGRITY.md:563-567`).
- **Fail soft — substitute AES-GCM when ChaCha20-Poly1305 is unavailable.**
  Rejected on evidence, not taste: `COMPLETION_PLAN.md` §7.1 "AES-GCM Cipher
  Fallback Removal — DONE" and §7.2 "X25519 SHA-256 Fallback Removal — DONE".
  The fallbacks existed and were removed; `spec/PROTOCOL.md:347` records that
  the AES path was `gcm(aes)` through the kernel crypto API. A substitution
  also breaks `spec/SECURITY.md:46-48`, whose Critical classification assumes
  one suite.
- **Make the suite a module parameter.** Rejected because a parameter is
  negotiation with one's own configuration, and the operator's write becomes
  indistinguishable from a compromise — RT-T05's problem in one knob
  (`spec/RUNTIME_INTEGRITY.md:1013-1021`, where `takeover` is `0644` and its
  change is journalled nowhere). A suite that can be set to something else per
  host cannot be attested as a suite at all.
- **Bridge every version to every other version, endpoint-side.** Rejected
  because the bridge already terminates one version and initiates another
  (`spec/SECURITY.md:416-418`, `bridge/pool_bridge.c:630-637`), and because a
  endpoint that bridges to itself has no boundary to attest across.

## ISO clause that makes this architectural

- **ISO/IEC/IEEE 42020:2019, Annex E.2.1 (architecture as constraint)** —
  verified against the standard's text at
  `papers/42020/text/111-e-2-architecture-concepts.md`. It names exactly this
  move: an architecture constrains the design space "to close off parts of the
  design space that are showing to be prone to undesirable emergent
  properties", and one reason for constraining is "to avoid designs that would
  cause incompatibilities among implementations on platforms or technologies of
  different capabilities". The fixed suite closes off the negotiation space;
  the platform-compatibility reason is `pool.ko` versus `pool.sys` versus the
  daemon.
- **ISO/IEC/IEEE 42020:2019, 8.4.6 e) and f)** — characterising tradeoffs
  "between and within proposed solutions" and their "negative and positive
  influences". Verified against
  `papers/42020/text/073-8-4-6-characterize-solutions-and-the-tradespace.md`.
  A decision recorded with its rejected options is 42020's tradespace
  artefact; a decision recorded without them is a comment.
- **ISO/IEC/IEEE 42020:2019, 8.4.8 h) (capture rationales)** — verified
  against `papers/42020/text/075-8-4-8-capture-architecture-concepts-and-properties.md`:
  *"Capture key architectural concepts, properties of interest, rationales,
  conditions, constraints and assumptions in the specified form."* This is the
  claim that used to rest on 42010's `5.3`.
- **ISO/IEC/IEEE 42010:2022, clause 5.3 (rationale)** — *clause number taken
  from `../architecture-description.md` §3 and §5; not independently verified
  against the 42010 text, which is not on this machine, and the edition year is
  carried from the same secondary account — see that file's §1 note.* A
  rationale is a required element type of a conforming architecture description,
  and the decision-to-rejected-options record is its content.
- **ISO/IEC 25010, compatibility characteristic (co-existence and
  interoperability)** — *characteristic name from 42020 Annex E.6.5.3.2,
  which names ISO/IEC 25010's eight product-quality characteristics; the
  sub-characteristic numbers are not verified here.* Interoperability is
  achieved by versioning plus the bridge rather than by negotiation, which is
  a compatibility decision, not an implementation one.

## Evidence

- `common/pool_crypto_policy.h:38-44` — the five named primitives.
- `common/pool_crypto_policy.h:55` — `POOL_POLICY_NO_NEGOTIATION`.
- `common/pool_crypto_policy.h:62` — `POOL_POLICY_FAIL_HARD`.
- `common/pool_proto.h:26-27` — `POOL_VERSION` 4, `POOL_VERSION_PQC` 3.
- `.github/copilot-instructions.md:15-26` — "Crypto Suite Policy (Fixed, No
  Negotiation)" and its three rules.
- `linux/pool_crypto.c:262` — `pool_crypto_selftest_hmac()` inside
  `pool_crypto_init()`.
- `linux/pool_crypto.c:106,148,153,217,234` — `-EACCES` from the self-tests.
- `linux/pool_main.c:673` — `pool_crypto_init()` at module init.
- `spec/SECURITY.md:46-48` — the Critical classification assuming one suite.
- `spec/SECURITY.md:277` — "POOL v1 uses a fixed crypto suite with no
  algorithm negotiation."
- `spec/SECURITY.md:412-418` — the policy tension, stated plainly: additive,
  not a fallback.
- `spec/SECURITY.md:533-542` — the design philosophy and the 15-version field.
- `spec/PROTOCOL.md:145-146` — "nothing is negotiated"; refuse v3 without a KEM
  key.
- `spec/PROTOCOL.md:616-623` — P13's implementation note: checked, not agreed.
- `bridge/pool_bridge.c:630-637` — `--pool-version` parse and its error.
- `tests/features/kernel_module.feature:194-198` — "A peer on another protocol
  version is refused, not negotiated".
- `tests/features/runtime_integrity.feature:29` — "pool_crypto_gen_keypair
  should fail hard without curve25519 KPP".
- `COMPLETION_PLAN.md` §7.1, §7.2 — the AES-GCM and SHA-256 fallback removals.
- `spec/RUNTIME_INTEGRITY.md:524-541` — RT-X01, the second crypto path this
  decision prevents.

## Related

- [ADR-0002](ADR-0002-os-named-directories.md) — the other half of the
  "one engine, one suite" story: the suite is fixed *and* the platform code is
  layered, so a second suite has nowhere to hide.
- [ADR-0005](ADR-0005-dependency-inversion-ports.md) — `common/
  pool_crypto_policy.h` is a declared port, which is what keeps an adapter
  from re-implementing a primitive the policy names.
- [ADR-0004](ADR-0004-verify-by-behaviour.md) — the suite is verified by
  running its primitives, not by inspecting the binary.
- `spec/PROTOCOL.md` §4 (Cryptography) and §13.9 (Version Downgrade
  Prevention).
- `spec/SECURITY.md` §5 (Crypto-Specific Incident Playbooks) and §6 (Version
  Transition Guidance).
- `spec/RUNTIME_INTEGRITY.md` §2.5 (RT-X01) and §3 (the tenets).
- `.github/copilot-instructions.md` §"Crypto Suite Policy".
