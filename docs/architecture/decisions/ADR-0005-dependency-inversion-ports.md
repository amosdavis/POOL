# ADR-0005 — Cross-layer edges pass only through declared ports

- **Status:** Accepted
- **Date:** 2026-12-08
- **Concerns:** C-09, C-11 (from ../stakeholders.md)
- **Deciders:** Drake Davis

## Context

The tree is laid out by operating system, not by layer
(ADR-0002), and `docs/architecture/model.toml` carries the layering instead.
Five ranked layers are declared at `docs/architecture/model.toml:22-26`:

```toml
[layers]
interface  = { rank = 0, description = "Wire protocol, public headers, userspace CLI surface" }
container  = { rank = 1, description = "Process / module boundaries: kernel module, daemons, services" }
component  = { rank = 2, description = "Functional components: crypto, session, journal, net, telemetry" }
framework  = { rank = 3, description = "Platform adapters: Linux/macOS/Windows platform glue, bridge/shim/relay/vault" }
frame      = { rank = 4, description = "Foundational primitives: state machine, integrity, platform abstraction, proto" }
```

The Dependency Rule `scripts/check-architecture.sh` enforces is that a
dependency points inward: `layer_of(a) <= layer_of(b)` for an include of `b`
from `a`, modulo a tolerance for same-layer includes. `[edges]`
(`model.toml:88-93`) names the four permitted inward edges
(`interface->container`, `container->component`, `component->framework`,
`framework->frame`), and the comment above it states the rule the linter
implements:

> "Edges that skip a layer are forbidden unless they target a port declared
> under `[ports]` (Dependency Inversion)."

Six ports are declared at `model.toml:96-110`, each with a `provided_by` and
a `consumed_by`:

| Port | provided_by | consumed_by |
|------|-------------|-------------|
| `common/pool_platform.h` | framework | frame |
| `common/pool_crypto_policy.h` | framework | frame |
| `common/pool_state.h` | framework | frame |
| `common/pool_proto.h` | framework | interface |
| `common/pool_ident.h` | framework | frame |
| `common/pool_hs2.h` | framework | frame |

Without that declaration the linter would have to choose between two bad
answers. Either it rejects every `component -> frame` edge that skips
`framework` — and `linux/pool_session.c` including `common/pool_state.h` is
exactly that edge, so the module would not lint — or it accepts any inward
edge at any distance, and the layer-skipping case the model exists to catch
becomes invisible. The ports are the difference between a rule and a
preference.

The cost of the declaration is real and is measured: `model.toml`'s `[ports]`
and the linter's `PORTS` array (`scripts/check-architecture.sh:105`) are two
tables that must agree, and `scripts/check-model-consistency.sh` exists only
to keep them from drifting apart (CR-2).

## Decision

**An edge that skips a layer is admitted only when its target is a declared
port.** Concretely:

- A cross-layer `#include` that is not adjacent and not inward-adjacent must
  resolve to a path named in `[ports]` in `docs/architecture/model.toml`
  **and** to an entry in the linter's `PORTS` array. Both, in the same commit.
- A port is a *header* that an inner layer exposes and an outer layer
  consumes. It declares no implementation: `common/pool_crypto_policy.h` is
  the model — "declares NO functions and defines NO runtime behavior"
  (`docs/architecture/quality.md` §2.8's Replaceability (crypto) row, citing
  `common/pool_crypto_policy.h:11-18`).
- Adding a port is a decision, not a workaround. If the linter reports drift
  on an edge that looks legitimate, the first question is whether the edge
  belongs at that layer at all; the second is whether it needs a port; the
  third is whether the two files are in the same layer and the model is wrong.
- `linux/pool.h` is **not** a port. It is the module's public contract and
  sits at `interface` (rank 0); the linter keeps it distinguishable from a
  port through its `PUBLIC_CONTRACT` table (`scripts/check-architecture.sh:114`).
  A public header and a DI port are different devices and are named
  differently in the model for that reason.
- The port set is closed by check, not by convention: CR-2 fails when
  `model.toml`'s `[ports]` and the linter's `PORTS` disagree in *either*
  direction, so a port added on one side alone is red.

## Consequences

**Cheaper:**

- An inward edge that looks like drift has a named resolution. ADR-0002's
  OS-named directories mean `linux/pool_session.c -> common/pool_state.h`
  crosses three directory families; the port makes that edge legal *and*
  legible, where "component may include frame" would leave a reader to
  re-derive the rule from the linter's source.
- A second crypto path is prevented by construction rather than by review.
  `common/pool_crypto_policy.h` as a port means a platform adapter depends on
  the policy instead of re-implementing a primitive; `windows/` has no AES-GCM
  fallback and `linux/pool_crypto.c` has no SHA-256 ECDH fallback for the same
  reason (`.github/copilot-instructions.md` "Crypto Suite Policy").
- The port list is a one-screen answer to "what may a platform implement?" —
  six headers, which is also the answer to C-12's "what does each platform
  give up?".
- A new platform is an adapter over six ports. `macos/pool_darwin_platform.c`
  and `windows/pool_win_platform.c` are both that, which is what makes
  `quality.md` §2.8's Reusability row ("one `common/` source set linked into
  every platform") a claim rather than an aspiration.

**More expensive:**

- Two tables instead of one. Every port is a `[ports]` entry *and* a `PORTS`
  array entry, and `scripts/check-model-consistency.sh` is the extra gate that
  exists because of it. A port added in one place alone fails CR-2.
- The port list is a maintenance surface. `common/pool_hs2.h` was found in
  the linter's table and absent from `model.toml`'s `[ports]` — the drift the
  CR-2 check was written for, found by running it.
- A port that nobody consumes is still a port. Nothing in the tree checks
  that a declared `consumed_by` layer actually includes it, so a port can be
  declared and orphaned; `check-architecture.sh` resolves includes, it does
  not require them.
- The five layers are not Clean Architecture's. `viewpoints.md` V-01's
  anti-claim says so directly: "a reader expecting
  `entity`/`usecase`/`interface`/`framework`/`drivers` will not find them."
  The Dependency Rule is borrowed; the labels are POOL's, and a reader who
  maps one onto the other will be briefly wrong.

**A future maintainer must now:**

- Add a `[ports]` entry **and** a `PORTS` entry in the same commit, then run
  `bash scripts/check-model-consistency.sh`.
- Not resolve drift by widening the rule. The linter's exit 2 on an include it
  could not resolve exists so that an unchecked include cannot read as a pass;
  "add it to `[edges]`" is a bigger change than "declare a port" and should
  say so.
- Keep `PUBLIC_CONTRACT` honest: a header that is a public API and not a port
  belongs there, not in `[ports]`.
- Re-run `bash scripts/check-architecture.sh` after any layer change; it is
  the gate that fails, and it runs in `.github/workflows/kernel-build.yml`
  before any build step.

## Alternatives rejected

- **Allow any inward edge at any distance.** Rejected because it makes the
  layer model decorative: `component -> frame` would be legal without
  declaring anything, and the layer-skipping case RT-X01 exists to catch
  (`spec/RUNTIME_INTEGRITY.md` §2.5) would never fire. The rule would then be
  "no outward edges", which `linux/Kbuild`'s VPATH build already guarantees
  and which no linter needs to enforce.
- **Restructure the directories by layer** (`interfaces/`, `containers/`,
  `components/`, `adapters/`, `foundation/`). Rejected in ADR-0002 on build
  facts, and this ADR inherits that rejection: `linux/Kbuild:5-12` VPATH-links
  five `../common/*.o` into the module, `debian/pool-dkms.dkms` encodes the
  `linux/` path, and the platform service units encode theirs. Renaming would
  break four packaging paths to satisfy one linter.
- **No model file at all — enforce the rule in the linter alone.** Rejected
  because the linter's `RANK`, `MAPPING` and `PORTS` tables are hand copies of
  `model.toml` (the header of `scripts/check-model-consistency.sh` says why:
  the kernel-build CI image has no TOML parser). A second source of truth
  needs a correspondence rule to keep it honest, and CR-2 is that rule. Without
  `[ports]` in the model there would be nothing for CR-2 to check, so the
  duplicated table would be free to drift — which is what happened before
  `check-model-consistency.sh` existed.
- **Make every frame header a port, no declaration needed.** Rejected because
  it erases the distinction the model is built on. `common/pool_state.h` is a
  port because a framework adapter consumes it inward; `common/pool_ed25519.c`
  is frame-layer *implementation* and is not a port at all. A rule that makes
  everything a port makes the declaration meaningless, and
  `PUBLIC_CONTRACT` would have nothing to be different from.
- **Enforce ports with a test rather than a linter.** Rejected on the tenet
  T2 reading of *this* decision: the property is structural, and ADR-0004's
  own note concedes the linters own structure ("`scripts/check-architecture.sh`,
  `scripts/check-model-consistency.sh`; duplicating it as 'behaviour' would
  leave the decision cases unverified"). A behavioural test could assert that
  six ports are declared; it could not assert that an edge is legal, because
  legality is a property of the include graph and not of a running binary.

## ISO clause that makes this architectural

- **ISO/IEC/IEEE 42020:2019, 8.4.8 l) (develop an architecture description)**
  — verified against
  `papers/42020/text/075-8-4-8-capture-architecture-concepts-and-properties.md`:
  *"Develop an architecture description consisting of relevant viewpoints,
  views, models, model correspondences…"*, with a NOTE 3 pointing at 42010. A
  port is a relationship between two views' elements, which is what "model
  correspondences" names. This is the claim that used to rest on 42010's
  `5.5 / 5.22-23`.
- **ISO/IEC/IEEE 42010:2022, 5.5 / 5.22-23 (architecture descriptions;
  architecture views)** — *clause numbers from a secondary account; not
  verifiable on this tree. `papers/42010/text/` does not exist, so the "verified
  against" these two citations used to carry named files that are on no tree.
  The edition year is carried from the same secondary account — see
  `../architecture-description.md` §1's note.*
- **ISO/IEC/IEEE 42020:2019, 8.4.3 f) (stakeholders and concerns)** — verified
  against `papers/42020/text/070-8-4-3-characterize-problem-space.md`: *"Identify
  stakeholders and their concerns corresponding to each of these problems and
  opportunities."* This is the claim that used to rest on 42010's `5.4`.
- **ISO/IEC/IEEE 42010:2022, 5.4 (stakeholders and concerns)** — *clause number
  from a secondary account; not verifiable on this tree, as above.* C-09
  ("which layer may depend on which, and how is that enforced?") and C-11
  ("where does a cross-layer dependency go when no inward edge exists?") are
  the concerns this decision answers; the `Concerns:` header line is the trace.
- **ISO/IEC/IEEE 42020:2019, 8.4.7 (formulate candidate architectures)** —
  verified against
  `papers/42020/text/074-8-4-7-formulate-candidate-architecture-s.md`, whose
  step b) is "devise structural, behavioral and organizational concepts and
  properties". The five ranked layers and the port device are the structural
  concepts POOL devised.
- **ISO/IEC/IEEE 42020:2019, 8.4.6 e)/f) (characterize solutions and the
  tradespace)** — verified against
  `papers/42020/text/073-8-4-6-characterize-solutions-and-the-tradespace.md`.
  The five rejected alternatives are the characterisation, including the
  status quo (the linter alone), which 8.4.6 e) counts as a candidate.
- **ISO/IEC/IEEE 42020:2019, 5.6 (relationship of architecture to design)** —
  verified against
  `papers/42020/text/042-5-6-relationship-of-architecture-to-design.md`.
  "Which file includes which" is design detail; "an edge that skips a layer
  must be a declared port" is the architectural constraint that survives into
  it.
- **ISO/IEC/IEEE 42020:2019, Annex E.2.1 (architecture as constraint)** —
  verified against `papers/42020/text/111-e-2-architecture-concepts.md`. The
  port rule removes "include whatever you need" from the set of acceptable
  dependencies, which is the constraint sense of the annex.
- **Clean Architecture, the Dependency Rule and the Dependency-Inversion port
  pattern** — Robert C. Martin, 2017. Informative, not an ISO standard;
  `docs/architecture/iso-references.md` §2 and §4 record it as the origin of
  the layering, with the note that POOL's five layer *labels* are its own.

## Evidence

- `docs/architecture/model.toml:22-26` — the five ranked layers.
- `docs/architecture/model.toml:88-93` — `[edges]`, the four permitted inward
  edges, and the comment stating the skip-a-layer rule.
- `docs/architecture/model.toml:96-110` — `[ports]`, the six declared ports
  with `provided_by`/`consumed_by`, and the Clean Architecture comment above
  `common/pool_crypto_policy.h`.
- `docs/architecture/model.toml:19` — `schema = "pool.architecture.v1"`, the
  one model kind the description declares.
- `scripts/check-architecture.sh:105` — the linter's `PORTS` array, the
  second half of every port declaration.
- `scripts/check-architecture.sh:114` — `PUBLIC_CONTRACT`, which keeps
  `linux/pool.h` distinguishable from a port.
- `scripts/check-architecture.sh:16,270,278,282` — the exit codes: 0 clean,
  1 drift, 2 a source with no layer entry, an include resolving to no file, or
  a target with no layer.
- `scripts/check-model-consistency.sh:10-22,173-182` — CR-2's four
  bidirectional checks and its exit codes; the gate that makes the two port
  tables one rule.
- `common/pool_crypto_policy.h:11-18` — "declares NO functions and defines NO
  runtime behavior": a port is a contract, not an implementation.
- `linux/Kbuild:5-12` — the VPATH build that links five `../common/*.o` into
  the module, the build fact ADR-0002's rejection of directory restructuring
  rests on.
- `windows/Makefile:51-56`, `tests/unit/Makefile:34` — the same five `common/`
  sources as `ENGINE_SRCS` and as `COMMON`, which is what makes "one source
  set, three platforms" checkable.
- `docs/architecture/viewpoints.md` V-01 §3 (model kind, machine-checkable)
  and §6 (the four anti-claims, including "it does not claim the five layer
  names are Clean Architecture's").
- `docs/architecture/overview.md` — "Why the directories are still OS-named",
  the prose form of ADR-0002.
- `spec/RUNTIME_INTEGRITY.md` §2.5 (RT-X01: Architecture Drift), including its
  own gap note that the linter "guards `#include` structure, not dynamic
  dispatch".
- `.github/workflows/kernel-build.yml` — "Architecture layering check" and
  "Model consistency check", both run before the builds, with
  `docs/architecture/**` and `scripts/check-architecture.sh` in the workflow's
  `paths:` filter.

## Related

- [ADR-0001](ADR-0001-fixed-cipher-suite.md) — the fixed suite is what the
  `common/pool_crypto_policy.h` port exists to protect: an adapter depends on
  the policy instead of substituting a primitive.
- [ADR-0002](ADR-0002-os-named-directories.md) — why the directories are
  OS-named and the layering lives in `model.toml`. This ADR is the rule that
  makes that layout lintable; ADR-0002 is why the layout is what it is.
- [ADR-0003](ADR-0003-iso-42010-conformance.md) — the rule that every clause
  claim names the file it was read from, which the clause section above
  follows.
- [ADR-0004](ADR-0004-verify-by-behaviour.md) — why this decision is enforced
  by linters and not by a test: it is structure, and ADR-0004's own rejected
  alternative names the three linters as the structural check.
- `docs/architecture/model.toml` — the model this decision governs.
- `docs/architecture/viewpoints.md` V-01 — the viewpoint this decision is
  constructed under, and the anti-claims a reader must not over-read.
- `docs/architecture/traceability.md` — RT-X01, the failure mode the port rule
  serves.
- `scripts/check-architecture.sh`, `scripts/check-model-consistency.sh` — the
  two gates this decision is enforced by.
