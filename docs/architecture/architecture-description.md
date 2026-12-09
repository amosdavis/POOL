# POOL Architecture Description

**Standard:** ISO/IEC/IEEE 42010:2022, *Systems and software engineering —
Architecture description*. 42020's Bibliography entry [29] carries that
subtitle for 42010 and gives it **no year**; the `:2022` is the edition this
description means rather than one this workspace evidences, and the note under
§1 is where the basis for keeping it is written down.
**Companion process standard:** ISO/IEC/IEEE 42020:2019, *Software, systems
and enterprise — Architecture processes* — the running head of the copy on
disk. The subtitle this file used to give 42020, "…Architecture description
process reference model", is on no edition: "…Architecture description" is
42010's subtitle and "process reference model" is what 42020 clause 0.5 calls
itself.

This file is POOL's **architecture description** in the sense of 42010
clause 3.3. 42020's own 3.5 does not carry the long definition this file used
to quote from it; on disk it reads in full: *"work product (3.26) used to
express an architecture (3.3)"*, with the source bracket
`[ISO/IEC/IEEE 42010:2011, 3.3, modified — The abbreviated term has been
removed.]`. The longer formulation — "coincident collections of models,
methods, descriptive technologies and views, established to aid in the
understanding of a system by its stakeholders" — is 42010's own and is
carried from a secondary account: the string "coincident" appears nowhere in
42020's text. It is the artifact that makes the rest of `docs/architecture/`
legible:

| Artifact | 42010 role |
|----------|-----------|
| [`model.toml`](model.toml) | the *model* — a typed architecture model (one model kind, five layers) |
| [`overview.md`](overview.md) | a *view* — the structural view, written for a first-time reader |
| [`protocol-architecture.md`](protocol-architecture.md) | a *view* — the C1–C48 component view, one row per element |
| [`traceability.md`](traceability.md) | a *correspondence* — tenets/failure modes → the scenario that verifies them |
| [`stakeholders.md`](stakeholders.md) | *stakeholders* and *concerns* — the register **42020 8.4.3 f)** asks for, "Identify stakeholders and their concerns corresponding to each of these problems and opportunities"; the 42010 numbers this row used to cite (5.3/7.4) are unverified, see the note under §1 |
| [`viewpoints.md`](viewpoints.md) | *viewpoints* — the conventions each view above is built under |
| [`decisions/`](decisions/) | *architecture decisions* and their *rationale* (ADRs) |
| [`conformance.md`](conformance.md) | the *conformance statement* — what 42010 requires and where POOL meets it |
| [`quality.md`](quality.md) | the *quality model* — ISO/IEC 25010 characteristics mapped to POOL's measures |

## 1. Scope of this description (42020 8.4.8 b); 42010 clause 4 unverified

This architecture description covers **POOL as a system**: the Linux kernel
module (`pool.ko`), the Windows kernel driver (`pool.sys`) and user-mode
engine, the macOS/BSD daemon, the four adoption tools (`pool_bridge`,
`libpool_shim.so`, `pool_vault`, `pool_relay`), the cross-platform `common/`
frame code, the platform adapters, and the CI that keeps them consistent.

It does **not** cover:

- the IETF draft text itself (`ietf/draft-davis-pool-0*.xml`) — that is a
  *protocol* specification, described here only through the views below;
- the Debian/DKMS, MSI and launchd packaging pipelines, except where a
  packaging path forces a layering decision (see
  [ADR-0002](decisions/ADR-0002-os-named-directories.md));
- the browser extension, which was removed (see `COMPLETION_PLAN.md`);
- hardware selection and board bring-up.

**The clause numbers this file cites.** 42010's text is **not on this
machine.** The store holds 42020:2019's text — 133 clause files at
`C:/Users/adavi068/papers/42020/text/`, one per clause, an absolute user path
rather than a repo-local directory; there is no `papers/` inside the repository
and 42010 has never been textified. 42020 clause 2 states the consequence for
the whole tree: *"There are no normative references in this document."* 42010
is therefore bibliography-only here, and every 42010 clause number anywhere in
`docs/architecture/` is carried from a secondary account rather than read from
the standard. The one 42010 datum on disk is 42020 3.5's source bracket, which
names `ISO/IEC/IEEE 42010:2011, 3.3`.
[`iso-references.md`](iso-references.md) §5 records which numbers are verified
against 42020's text and which are not, and
[ADR-0003](decisions/ADR-0003-iso-42010-conformance.md)'s Decision rule 1 is
the rule that governs them: *a clause whose number came from a secondary source
is marked **not independently verified** rather than silently asserted.*

Two practices follow, and every heading below obeys one of them.

**Re-point.** Where a verified 42020 clause already says what the heading
needs, the heading names that clause and the 42010 number is demoted to a
mark. §1's scope question is 42020 8.4.8 b) ("Define the purpose, scope,
breadth and depth for the necessary architecture views and models"). §2's list
is POOL's own construct, because 42020 clause 2 has no normative references to
list. §3's seven element types are 42020 8.4.8 l)'s ("Develop an architecture
description consisting of relevant viewpoints, views, models, model
correspondences"), whose NOTE 3 — *"See ISO/IEC/IEEE 42010 for more
information on these architecture description concepts"* — is the one place
42020 itself points at 42010 for them. §4's governance directive is 42020
6.4.1 f). §5's rationale is 42020 8.4.8 g) and h) ("Capture architecture
decisions and architectural characteristics in the specified form" / "Capture
key architectural concepts, properties of interest, rationales, conditions,
constraints and assumptions in the specified form"). §7's register is 42020
8.4.3 f) and 9.4.3 b), and §7's evaluation half is 42020 9.4.7 i). §8's gaps
are 42020 clause 9. Every one of those numbers was read from the file named
above; none is remembered.

**Mark.** Where no verified clause carries the claim, the 42010 number is kept
and labelled. Every remaining `42010 3.3`, `42010 3.5`, `42010 4`,
`42010 4.2`, `42010 5.3`, `42010 5.4`, `42010 5.5`, `42010 5.6`,
`42010 5.10`, `42010 5.22-23`, `42010 7.4` and `42010 7.4.6` anywhere under
`docs/architecture/` is one of those, and so is 42030's `5.3` in §8 — 42030's
text is off disk entirely. The numbers
are **not** deleted: 42010 is the architecture-*description* standard and is
the right frame for an architecture description, so the reference stands and
only the number under it is unproven.

**The edition year.** The `42010:2022` used throughout `docs/architecture/` is
carried on the same footing, and the policy is the one
[`iso-references.md`](iso-references.md) §5 records: the citations stay, and
this note is the pointer. 42020 3.5's bracket says `42010:2011`, which proves
which edition 42020:2019 sourced its definitions from and nothing more; a
2011 rewrite would be the same unsourced act in the other direction. What is
load-bearing — the year in §2's table, the year in ADR-0003's Decision — is
marked where it appears.

## 2. Normative references (POOL's own list — 42020 clause 2 has none; 42010 clause 4.2 unverified)

| Reference | Used here for |
|-----------|---------------|
| ISO/IEC/IEEE 42010:2022 *(the year is carried, not evidenced — §1's note)* | terms of art: architecture description, stakeholder, concern, viewpoint, view, model kind, correspondence, rationale |
| ISO/IEC/IEEE 42020:2019 | the process reference model: governance, management, conceptualization, evaluation, elaboration, enablement |
| ISO/IEC/IEEE 42030:2019 | architecture *evaluation* — the evaluation approach in §6 below |
| ISO/IEC/IEEE 15288:2023 | system life-cycle processes — where POOL's architecture fits the technical process group |
| ISO/IEC/IEEE 12207:2017 | software life-cycle processes — implementation and verification activities |
| ISO/IEC 25010:2023 | the product quality model in [`quality.md`](quality.md) |
| ISO/IEC 25012:2008 | data quality — the journal and telemetry records |
| ISO/IEC/IEEE 26531 | content management for product data — the audit journal's role |

Where this file uses a term in bold on first use, it is a 42010 term of art
and [`viewpoints.md`](viewpoints.md) §1 gives its definition and clause.

## 3. Architecture description elements (42020 8.4.8 l; 10.4.3 and 10.4.4 govern the elements; 42010's clause numbers unverified)

42010 requires an architecture description to carry seven element types. The
requirement itself is 42020 8.4.8 l), which states it in words that carry no
clause number of 42010's: *"Develop an architecture description consisting of
relevant viewpoints, views, models, model correspondences and express them in
the specified form with a level of detail, correctness and completeness
suitable for their intended use"*, with a NOTE 3 that points at 42010 for
those concepts. The **count of seven** is 42010's and is unverified (§1's
note); the seven named in the table are the ones
[`viewpoints.md`](viewpoints.md) and [`conformance.md`](conformance.md) §2
enumerate. This table says where each one lives in POOL, and — just as
important — where it does *not* live yet.

| # | 42010 element *(clause number unverified)* | POOL's instance | Status |
|---|---------------|-----------------|--------|
| 1 | **Stakeholders** | [`stakeholders.md`](stakeholders.md) §1 | added by this change |
| 2 | **Concerns** | [`stakeholders.md`](stakeholders.md) §2 (C-01…C-18) | added by this change |
| 3 | **Viewpoints** | [`viewpoints.md`](viewpoints.md) §2 (V-01…V-07) | added by this change |
| 4 | **Views** | `overview.md` (V-01), `protocol-architecture.md` (V-02), `traceability.md` (V-03), `quality.md` (V-06) | existed; now named and indexed |
| 5 | **Model kinds** | `model.toml` — one *typed layer* model kind, `schema = "pool.architecture.v1"` | existed; schema name now normative |
| 6 | **Correspondence rules** | `scripts/check-architecture.sh` (include graph ↔ layers), `scripts/check-model-consistency.sh` (model ↔ linter), `scripts/check-traceability.sh` (tenet → scenario in `traceability.md`) | existed; now stated as rules, not just scripts |
| 7 | **Rationale** | `decisions/ADR-*.md`, plus `spec/RUNTIME_INTEGRITY.md` §3 (the eight design tenets) | existed informally; now a log |

Three of those seven were the weakest links before this change: **correspondence
rules** existed only as the behaviour of two shell scripts, and **rationale**
existed only inside prose. Both are now named artifacts.

## 4. Correspondence rules (42020 8.4.8 l)'s "model correspondences", 10.4.4, 6.4.1 f)

A *correspondence rule* states how elements of one model relate to elements of
another. POOL has four, and each one is machine-checked:

### CR-1 — Source tree ↔ typed model
> Every tracked `.c`/`.h` file resolves to exactly one of the five layers, and
> every `#include "…"` that resolves to a tracked file either points inward
> (rank ≥ the includer's) or targets a declared **port**.

- Declared in: [`model.toml`](model.toml) `[mapping]`, `[edges]`, `[ports]`.
- Checked by: `scripts/check-architecture.sh` (exit 1 on drift, exit 2 on a
  coverage gap — an include it could not resolve is a failure, not a pass).
- Failure mode: **RT-X01** (Architecture drift), `spec/RUNTIME_INTEGRITY.md` §2.5.
- Scenario: `RT-X01 - Typed architecture model declares five layers`,
  `RT-X01 - Architecture drift linter is present and executable`.

### CR-2 — Typed model ↔ linter tables
> The linter's `RANK`, `MAPPING` and `PORTS` tables are a hand copy of
> `model.toml` because the linter must run in the minimal kernel-build CI image
> with no TOML parser. Every entry in one table must resolve to the same layer
> in the other, in **both** directions.

- Declared in: the header comment of `scripts/check-model-consistency.sh`.
- Checked by: `scripts/check-model-consistency.sh` (exit 1 on divergence).
- Why it is a rule and not a comment: a duplicated table is a second source of
  truth, and 42010's correspondence-rule concept is exactly the device for
  keeping a second source honest.

### CR-3 — Tenet/failure mode ↔ verification scenario
> Every tenet (T1–T8) and every failure mode (RT-C/S/A/U/X/K/T families) in
> `spec/RUNTIME_INTEGRITY.md` §2 appears in **exactly one** row of
> `traceability.md`, and that row names a scenario that exists in
> `tests/features/*.feature`.

- Declared in: `traceability.md` "Coverage rule".
- Checked by: `scripts/check-traceability.sh` (exit 1 on a correspondence
  failure, exit 2 when it cannot read its inputs — a missing file, or no
  `Scenario:` line and no table row to check; neither of those is green).
  Rule 1 — every cited scenario title begins a `Scenario:` line in
  `tests/features/`; rule 2 — a row cites only the id it is labelled with,
  which is what "exactly one row" means when a row is the unit; rule 3 —
  every `RT-` id the spec names appears in the matrix; rule 4 — the counts
  are printed, in the voice `check-architecture.sh` established.
- Measured, not asserted. The gate's own line on this tree: *39 scenario
  citation(s) across 36 traceability row(s); 36 RT id(s) in
  `spec/RUNTIME_INTEGRITY.md`; 14 feature file(s); 0 drift(s)*.
- What it does **not** check, said plainly: a row may cite a real scenario
  that is the wrong one, and a *tenet* is not an `RT-` id, so rule 3 covers
  the failure-mode half of CR-3 and not T1–T8. `traceability.md` "Coverage
  rule" is where that limit is written down.

### CR-4 — Model ↔ TOML parse (added by this change)
> `docs/architecture/model.toml` must be a valid TOML document, so that any
> future consumer can read it with a real parser instead of `sed`.

- Checked by: `scripts/check-model-consistency.sh` — which **greps** the file,
  and does not parse it. Its only reader is `toml_section()` at `:43-45`, a
  `sed` range scanner, so a duplicate key is invisible to all four of its
  checks. That is the residue `conformance.md` **D-2** records. Before the fix
  the file carried two duplicate keys and a four-line comment block pasted
  twice, and **nothing noticed** because every consumer read it line-wise.

## 5. Architecture decisions (42020 8.4.8 g)/h); 42010's *rationale* element, clause number unverified

Decisions live in [`decisions/`](decisions/) as ADRs. Each one names the
concern it answers, the option taken, the options rejected, and the ISO clause
that makes the decision *architectural* rather than incidental. The log:

| ADR | Decision | Concerns | Status |
|-----|----------|----------|--------|
| [ADR-0001](decisions/ADR-0001-fixed-cipher-suite.md) | Fixed cipher suite, no negotiation; fail hard | C-01, C-04 | Accepted |
| [ADR-0002](decisions/ADR-0002-os-named-directories.md) | Keep OS-named directories; carry layering in `model.toml` | C-09, C-11 | Accepted |
| [ADR-0003](decisions/ADR-0003-iso-42010-conformance.md) | Constrain POOL to ISO/IEC/IEEE 42010, and say which clauses are verified | C-01, C-02, C-03, C-04, C-08, C-10 | Accepted |
| [ADR-0004](decisions/ADR-0004-verify-by-behaviour.md) | Verify by behaviour, not by binary identity (the tenet T2 choice) | C-05, C-06, C-07 | Accepted |
| [ADR-0005](decisions/ADR-0005-dependency-inversion-ports.md) | Cross-layer edges pass only through declared ports | C-09, C-11 | Accepted |
| [ADR-0006](decisions/ADR-0006-scope-of-the-architecture-description.md) | The scope of the architecture description: one description, seven viewpoints, a conformance statement, and no framework | C-09, C-13, C-14, C-18 | Accepted |

The **Concerns** column is copied from each ADR's own `**Concerns:**` header,
which is the record; this table and the index in
[`decisions/README.md`](decisions/README.md) are the two copies of it. Where
they disagree, the file is right. Nothing here is linted, so the claim is a
review artefact — the limit `stakeholders.md` §3 states of C-14.

## 6. Architecture evaluation (ISO/IEC/IEEE 42030)

42030 asks for an *evaluation approach*: what is evaluated, against what
criteria, by what method, with what result. POOL's approach is:

| 42030 element | POOL's instance |
|---------------|-----------------|
| Evaluator | CI (GitHub Actions `kernel-build.yml`, `tests.yml`, `behavioural-tests.yml`) plus the reviewer of every PR |
| Evaluation criteria | The eight design tenets (T1–T8) and the 36 documented failure modes — **measured**, 36 both ways: `grep -c '^| RT-'` over `traceability.md` and `grep -oE 'RT-[A-Z]+[0-9]+'` over `spec/RUNTIME_INTEGRITY.md` agree |
| Method | BDD scenarios over the built artefacts (`tests/features/*.feature`), C unit tests (`tests/unit/`), the three architecture linters (`scripts/check-architecture.sh`, `check-model-consistency.sh`, `check-traceability.sh`), and the runtime self-tests the module runs on itself |
| Frequency | Every push and every PR; the runtime self-tests every ~60 s in production |
| Result record | `tests/.run.txt` (tracked, so a diff shows what changed), the CI logs, `COMPLETION_PLAN.md` |
| Known non-conformances | §8 below, G-1…G-6; G-7 onward are quality-model gaps that live in [`quality.md`](quality.md) §6, which runs to G-18 |

The evaluation is **behavioural**, which is tenet T2 stated as an evaluation
rule: the suite exercises built binaries rather than inspecting source. That is
why `test_tko_verdict.c` is *built and run* rather than grepped
(`traceability.md`, "Resolved" note).

## 7. Stakeholder framework (42020 8.4.3 f), 9.4.3 b), 9.4.7 i); 42010's clause number unverified)

Stakeholders, their concerns, and the viewpoint that answers each concern are
in [`stakeholders.md`](stakeholders.md) and
[`viewpoints.md`](viewpoints.md). The short form:

| Register id | Stakeholder | Chief concern | Answered by |
|-------------|-------------|---------------|-------------|
| **S-01** | Node operator | "Did my peer lie to me?" | V-03 (verification), V-05 (runtime integrity) |
| **S-02** | Protocol designer | "Can I change the wire format without breaking a peer?" | V-02 (component view), V-04 (protocol view) |
| **S-03** | Kernel/platform maintainer | "Does this still build on all three platforms?" | V-01 (structural view), V-07 (build & CI) |
| **S-04** | Security reviewer | "What is the threat model, and what breaks it?" | V-05 (runtime integrity), `spec/SECURITY.md` |
| **S-05** | Adopter (legacy TCP app) | "Do I have to rewrite anything?" | V-04 (protocol/adoption view), `spec/MIGRATION.md` |
| S-07 / S-12, not a register row | Project maintainer | "Which claims are still true?" | V-06 (quality view), `COMPLETION_PLAN.md` |

The register ids name the row in [`stakeholders.md`](stakeholders.md) §1 that
each row summarises. Five of the six have a row of their own. The sixth does
not: the register has no stakeholder called "Project maintainer". The
concern that row states is C-18 ("Which of the documented gaps are closed, and
which are still open?"), and the register gives C-18 to S-07 (CI maintainer)
and S-12 (future maintainer of the decision log), so the cell names those two
rather than inventing an id.

This table is a summary; [`stakeholders.md`](stakeholders.md) §1 is the
register. Where they disagree, the register is right.

## 8. Known gaps (42020 clause 9, architecture evaluation)

An evaluation that reports no gaps is not an evaluation. These are the gaps
this description records, with the clause that names each:

| Gap | 42020/42010 clause | Description | Disposition |
|-----|--------------------|-------------|-------------|
| **G-1** | 42020 10.4.4 (develop models and views) | `model.toml` was not valid TOML — two duplicate keys, one duplicated comment block | **half closed.** The *file* is fixed: `model.toml` is 110 lines, `common/pool_state.c` appears once and `common/pool_crypto_policy.h` once per section, the four-line comment block is no longer pasted twice, and `bash scripts/check-model-consistency.sh` exits 0. The *enforcement* is not: the script has **no TOML parse at all**, `toml_section()` at `:43-45` being its only reader, so CR-4 remains stated rather than run. [`conformance.md`](conformance.md) **D-2** records the residue and [`quality.md`](quality.md) §6's G-1 row states the same split |
| **G-2** | 42020 8.4.3 f) (identify stakeholders and their concerns) | No stakeholder or concern register existed; concerns were implied by the tenets | **closed by this change** |
| **G-3** | 42020 9.4.8 (characterize based on assessment) | CR-3 (tenet → scenario coverage) is reviewed by hand, not linted | **closed by this change** — `scripts/check-traceability.sh` checks scenario existence, one row per id, and spec→matrix coverage, and prints its counts. Narrower than the rule it stands for: tenets are not `RT-` ids, so rule 3 covers failure modes only, and a row citing the *wrong* real scenario still passes |
| **G-4** | 42020 10.4.4 (model kinds) | One model kind only (typed layers). No behavioural/state-machine model is machine-checked, although `common/pool_state.c` implements one | Open — a state-table model would make RT-S05 lintable |
| **G-5** | 42020 6.4.5 (monitor and assess compliance with governance directives and guidance) | The "update both tables" rule is enforced by CR-2, but the *duplicate-entry* case was not | **open.** The two duplicates have been removed from the tree by hand, which is the fix and not the enforcement: all four of CR-2's checks are set-membership over extracted paths, so a duplicate on either side of the tie-break stays invisible. [`quality.md`](quality.md) §6's G-5 row and [`conformance.md`](conformance.md) **D-6** both say so |
| **G-6** | 42030 5.3 (evaluation approach — *42030's text is off disk, so this number is unverified like §1's 42010 numbers*) | No single place named the evaluator, criteria and method | **closed by this change** (§6) |

## 9. How to extend this description

1. **New concern?** Add a row to `stakeholders.md` §2 with a `C-nn` id, and
   name the viewpoint that answers it. If no viewpoint answers it, add one to
   `viewpoints.md` §2 — do not leave the concern orphaned.
2. **New view?** Add it to `viewpoints.md` §3 with its model kind, its
   correspondence rules and its owner. A view without a correspondence rule is
   an unenforced claim.
3. **New layer or mapping?** Edit `docs/architecture/model.toml` **and** the
   matching table in `scripts/check-architecture.sh` in the same commit; CR-2
   fails otherwise. Run `bash scripts/check-model-consistency.sh`.
4. **New architecture decision?** Add `decisions/ADR-nnnn-slug.md` from the
   template in `decisions/README.md`, and index it in §5 above.
5. **New failure mode?** Add it to `spec/RUNTIME_INTEGRITY.md` §2, a scenario
   to `tests/features/`, and a row to `traceability.md` — the three in one
   change set (CR-3).
6. **Always, before pushing:** `bash scripts/check-architecture.sh &&
   bash scripts/check-model-consistency.sh &&
   bash scripts/check-traceability.sh`.

## 10. Conformance statement

See [`conformance.md`](conformance.md) for the clause-by-clause statement of
what POOL's architecture description does and does not satisfy.
