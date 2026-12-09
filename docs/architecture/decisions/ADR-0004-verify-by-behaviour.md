# ADR-0004 — Verify by behaviour, not by binary identity

- **Status:** Accepted
- **Date:** 2026-12-08
- **Concerns:** C-05, C-06, C-07 (from ../stakeholders.md)
- **Deciders:** Drake Davis

## Context

Tenets T1–T8 are binding constraints
(`spec/RUNTIME_INTEGRITY.md:1101-1105`: "No code change shall be accepted if it
violates a tenet or creates a new path for one of the failure modes documented
in §2"). T2 is the one this ADR is about:

> **Tenet T2: Behavioral Verification Over Binary Verification**
> — "Verify what code *does*, not what code *is*. Monitor outputs and side
> effects against known-good behavioral models." Rationale: "If the binary can
> change at any time, verifying the binary's identity is unreliable. Verifying
> its *behavior* — that the right outputs are produced for given inputs — is
> more robust." (`spec/RUNTIME_INTEGRITY.md:1132-1139`)

The tree has already paid for the alternative. `tests/unit/test_tko_verdict.c`
exists because a print-only harness that carried a byte-identical copy of a
predicate "proved nothing", and because a source-text match on that predicate
"would prove even less, because the predicate is a decision and a decision has
cases" (`tests/steps/failure_mode_steps.go:1894-1901`). The harness
`#include "../../linux/pool_takeover.c"` and calls `pool_tko_verdict()`; the
step asserts the include is still there, "or it is testing a copy of the verdict
rather than the verdict" (`failure_mode_steps.go:1916-1920`). The same
distinction is recorded at `tests/features/failure_modes.feature:518-524`.

Two other paths in the repo take the identity route deliberately, and both
document why: `linux/Makefile:53-59` and `linux/Makefile:73-81` stamp each
installed binary to its own digest with `scripts/stamp-pin.sh` so that RT-U01
has a live refusal branch rather than `pin=ABSENT`, stamping *after* the
install "because the digest is of the bytes on disk". The `bridge/`, `relay/`,
`vault/` and `shim/` Makefiles do the same (`bridge/Makefile:42-53`,
`relay/Makefile:23,30`, `vault/Makefile:23,30`, `shim/Makefile:32,41`).

The consequence for this ADR series is the rule being adopted: **a verification
claim in an ADR must be a behaviour that was run, or it must say it was not.**

## Decision

Adopt T2 as the acceptance test for verification claims across the
architecture documentation and the test suite:

- A claim that something is *true of the code* is backed by a scenario that
  runs it, or is marked as a source assertion with the reason it cannot be run.
  `tests/features/failure_modes.feature:522-524` is the model: five RT-T* modes
  are source assertions "because what they describe — a reference taken in one
  function and dropped in another — is not reachable from a hosted toolchain."
- A test may not restate the thing it verifies. Either it includes and calls
  the production unit (`tests/unit/test_tko_verdict.c:1-14`,
  `tests/unit/Makefile:120-121`, run at `:130`) or the test says it is a copy.
- Where identity *is* the right check — an installed binary against a pin — the
  ADR or scenario says so and gives the reason, rather than implying it is a
  behavioural check.
- A verification that cannot be run in CI is a named gap, not a silent pass.
  `linux/Makefile:56-59`: on a non-Linux host "`tools` fails before reaching
  here and the stamp is simply not made — which is the correct outcome, not a
  silent pass."
- `spec/RUNTIME_INTEGRITY.md` §2.6's `RT-K*` modes and §2.7's `RT-T*` modes
  each have a named scenario
  (`docs/architecture/traceability.md:98-109`).

## Consequences

**Cheaper:**

- A test that runs the predicate catches a changed predicate. The six
  `test_tko_verdict` cases feed bytes to the real function and check the
  returned enum, so "a change to the verdict changes this test's result"
  (`tests/unit/test_tko_verdict.c:12-14`).
- Failure messages are about behaviour, so they are actionable. "The verdict
  harness should include the module's own source" names a fix; "assertion
  failed" does not.
- The eleven `RT-K*` scenarios and six `RT-T*` scenarios give every documented
  failure mode a consumer, which is what makes §2.6/§2.7 load-bearing rather
  than decorative.

**More expensive:**

- A hosted toolchain cannot reach kernel paths. The five un-runnable RT-T*
  modes stay source assertions, and the reason has to be written down every
  time (`failure_modes.feature:522-524`).
- Tests that include production `.c` files pull in the whole translation unit.
  `tests/unit/Makefile` carries `TKO_FLAGS` and a `kstub.h` shim for
  `test_tko_verdict` and `CFLAGS` for `test_wfp_ports` (`:120-121`) — kernel
  header shims that exist only because the alternative is a copy.
- Every behavioural claim needs a run. `traceability.md` and this series both
  inherit the obligation to re-run before asserting.

**A future maintainer must now:**

- Not write an ADR "Evidence" line that a grep produced, unless the line says
  it is a source assertion.
- Keep `tests/unit/test_tko_verdict.c` including
  `../../linux/pool_takeover.c` rather than copying the predicate;
  `failure_mode_steps.go:1917-1919` fails the suite if that include disappears.
- Add the scenario to `docs/architecture/traceability.md` when adding an
  `RT-K*`/`RT-T*` mode, since the coverage rule there is about scenarios
  existing (`traceability.md:98-109`).
- Re-run `make -C tests/unit` (targets at `tests/unit/Makefile:124-130`) before
  citing a verdict behaviour in a document.

## Alternatives rejected

- **Verify the binary's hash.** Adopted for installed binaries only, and
  explicitly *not* as the general rule: T2's rationale is that "if the binary
  can change at any time, verifying the binary's identity is unreliable"
  (`spec/RUNTIME_INTEGRITY.md:1137-1139`). The pin is a *deployment* check —
  "the digest is of the bytes on disk" (`linux/Makefile:75-76`) — layered on
  top of behaviour, not a substitute for it.
- **A print-only harness carrying a copy of the logic.** Rejected on evidence:
  it "proved nothing", and a byte-identical copy proves nothing a second time
  (`failure_mode_steps.go:1897-1899`). This is the harness `test_wfp_ports.c`
  and `test_tko_verdict.c` replaced.
- **Source-text matching as the primary check.** Rejected because "the predicate
  is a decision and a decision has cases"
  (`failure_mode_steps.go:1899-1900`). Retained as the fallback for the five
  unreachable modes, with the reason recorded
  (`failure_modes.feature:522-524`).
- **Run the kernel module in CI and assert on real packets.** Rejected on
  environment: the CI job installs `linux-headers`, `build-essential`, `bc` and
  `kmod` (`.github/workflows/kernel-build.yml:64-68`) and builds the module; it
  does not load it. The hosted-toolchain compromise is
  `tests/unit/test_tko_verdict.c`, which compiles the unit itself — "the only
  way to run it on a hosted toolchain is to compile the unit itself — the same
  reasoning as tests/unit/test_wfp_ports.c, which compiles the header pool.sys
  includes rather than a copy of what is in it"
  (`tests/unit/test_tko_verdict.c:8-11`).
- **Drop behavioural checks where the cost is highest and assert on structure
  everywhere.** Rejected because structure is what the linters already do
  (`scripts/check-architecture.sh`, `scripts/check-model-consistency.sh`);
  duplicating it as "behaviour" would leave the decision cases unverified, and
  RT-X01's own gap note says the linter "guards `#include` structure, not
  dynamic dispatch" (`spec/RUNTIME_INTEGRITY.md:555-557`).

## ISO clause that makes this architectural

- **ISO/IEC/IEEE 42020:2019, Annex E.2.1 (architecture as constraint)** —
  verified against `papers/42020/text/111-e-2-architecture-concepts.md`. T2 is
  a constraint on the design space: it removes "verify the hash" from the set
  of acceptable verification strategies for a changing binary.
- **ISO/IEC/IEEE 42020:2019, 8.4.6 e)/f) (characterize solutions and the
  tradespace)** — verified against
  `papers/42020/text/073-8-4-6-characterize-solutions-and-the-tradespace.md`.
  The four rejected alternatives above are the characterisation: each names the
  trade it declines.
- **ISO/IEC/IEEE 42020:2019, clause 4 (Conformance)** — verified against
  `papers/42020/text/036-4-conformance.md`, in particular 4.3's full-conformance
  criteria. This is the claim that used to rest on 42010's `5.10`. A conformance
  statement has to be about the described architecture's claims, which is why
  each claim here cites a file and a line.
- **ISO/IEC/IEEE 42010:2022, 5.10 (conformance)** — *clause number from a
  secondary account; not verifiable on this tree. `papers/42010/text/` does not
  exist, so the "verified against" this citation used to carry named a file that
  is on no tree. The edition year is carried from the same secondary account —
  see `../architecture-description.md` §1's note.*
- **ISO/IEC/IEEE 42020:2019, 8.4.3 f) (stakeholders and concerns)** — verified
  against `papers/42020/text/070-8-4-3-characterize-problem-space.md`: *"Identify
  stakeholders and their concerns corresponding to each of these problems and
  opportunities."* This is the claim that used to rest on 42010's `5.4`.
- **ISO/IEC/IEEE 42010:2022, clause 5.4 (stakeholders and concerns)** — *clause
  number from a secondary account; not verifiable on this tree, as above.*
  C-05/C-06/C-07 are the concerns this decision answers; the `Concerns:` header
  is the trace.
- **ISO/IEC/IEEE 42020:2019, 5.6 (relationship of architecture to design)** —
  verified against
  `papers/42020/text/042-5-6-relationship-of-architecture-to-design.md`.
  "How to test it" is design detail; "a test may not restate what it verifies"
  is the architectural constraint that survives into design.

## Evidence

- `spec/RUNTIME_INTEGRITY.md:1101-1105` — the tenets are binding constraints.
- `spec/RUNTIME_INTEGRITY.md:1132-1139` — Tenet T2, its rationale and the
  implementation requirements that follow it.
- `spec/RUNTIME_INTEGRITY.md:1141-1148` — T2's implementation requirements:
  crypto output spot-checks and HMAC cross-verification via an independent path.
- `spec/RUNTIME_INTEGRITY.md:555-557` — the linter's gap: structure, not
  dynamic dispatch.
- `tests/steps/failure_mode_steps.go:1894-1901` — why the print-only harness
  proved nothing.
- `tests/steps/failure_mode_steps.go:1901-1920` — `tkoVerdictIsRun()`, the
  include assertion and its message.
- `tests/unit/test_tko_verdict.c:1-14` — the harness includes the module's own
  source and calls the real function.
- `tests/unit/Makefile:120-121`, `:124-130` — the build rule, `TKO_FLAGS`, and
  `./test_tko_verdict` in the `all` target.
- `tests/features/failure_modes.feature:518-532` — the RT-T01 scenario and the
  recorded reason the other five modes are source assertions.
- `docs/architecture/traceability.md:98-109` — the RT-K*/RT-T* coverage rule
  and the current scenario counts (eleven and six).
- `linux/Makefile:53-61`, `linux/Makefile:73-81` — the digest stamp, and
  "not a silent pass" on a non-Linux host.
- `bridge/Makefile:42-53`; `relay/Makefile:23,30`; `vault/Makefile:23,30`;
  `shim/Makefile:32,41` — the same stamp in four more trees.
- `.github/workflows/kernel-build.yml:64-68` — the CI package set: build, not
  load.
- `docs/linux-any-port.md:36-39` — an older kernel builds without the feature
  and says so, rather than passing quietly.

## Related

- [ADR-0001](ADR-0001-fixed-cipher-suite.md) — the fixed suite is what the
  behavioural spot-checks check.
- [ADR-0002](ADR-0002-os-named-directories.md) — the layering the linters
  check, which is structure and not behaviour.
- [ADR-0005](ADR-0005-dependency-inversion-ports.md) — a port is a seam a
  behaviour test can drive; without declared ports there is nothing to inject.
- `spec/RUNTIME_INTEGRITY.md` §3 (Design Tenets, T1–T8), §2.6, §2.7.
- `docs/architecture/traceability.md` — the scenario map this ADR's rule
  depends on.
- `tests/unit/test_tko_verdict.c`, `tests/unit/Makefile`.
