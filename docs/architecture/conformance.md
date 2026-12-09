# POOL Architecture Description — Conformance Statement

> **What is claimed, and to what.** POOL claims conformance of its
> **architecture description** — the files under `docs/architecture/` — to
> ISO/IEC/IEEE 42010:2022, *Systems and software engineering — Architecture
> description*. Two marks on that citation: the subtitle is 42020's Bibliography
> entry [29]'s, and 42020's own 3.5 sources the term to `42010:2011, 3.3`, so
> the year is the edition this description means rather than one this workspace
> evidences — the policy is recorded in `architecture-description.md` §1's note.
> It does **not** claim that a POOL build, a `pool.ko` image or a
> `pool.sys` driver conforms to a product standard: 42010 describes
> descriptions, so the object under test is the documentation, not the code.
> ISO/IEC/IEEE 42020:2019 is followed as a **process reference model**
> (42020 clause 0.5), not as a description standard, and POOL's activity
> conformance is a claim of **tailored conformance** under 42020 clause 4.4 —
> four of the six architecture processes are performed, two of them as a
> documented absence rather than a process, and governance and management are
> collapsed into pull-request review. Every departure in §4 says which clause it
> departs from and carries a stable **D-n** id, so a cross-reference into this
> file survives a renumbering of the list.

## 1. Claim

POOL's architecture description conforms to ISO/IEC/IEEE 42010:2022 at the
level of a *conforming architecture description*: it carries all seven element
types — stakeholders, concerns, viewpoints, views, model kinds, correspondence
rules and rationale — each of them a named artifact in this directory rather
than an implication drawn from elsewhere. The requirement is **42020 8.4.8
l)**: *"Develop an architecture description consisting of relevant viewpoints,
views, models, model correspondences and express them in the specified form…"*,
whose NOTE 3 points at 42010 for those concepts. The enumeration into **seven**
is 42010's and its clause number (`5.3`) is unverified — `architecture-description.md`
§1's note is where that is recorded; the seven types themselves are the ones
§2 and §3 of this file and `viewpoints.md` both enumerate.
Two of the seven carry a **Yes** verdict (§2: viewpoints, views) and five carry
a **Partial**, each with the clause that names why and the artifact that would
close it. POOL follows the process reference model of ISO/IEC/IEEE 42020:2019
for the activities it performs: architecture conceptualization (clause 8),
architecture evaluation (clause 9), architecture elaboration (clause 10) and
architecture enablement (clause 11) are performed, with the first three
machine-checked where a check exists and enablement Partial; architecture
governance (clause 6) and architecture management (clause 7) are **not**
performed as separate processes — a single maintainer exercises both through
pull-request review — and §4 records that collapse as a departure rather than
presenting it as conformance. The claim is *tailored* conformance in the sense
of 42020 clause 4.4 and its normative Annex A: the selected processes are
declared here, and the rationale for the selection is this section and §4.

## 2. Element-by-element conformance (42020 8.4.8 l); 42010's clause number unverified

42020 8.4.8 l) requires an architecture description to consist of "relevant
viewpoints, views, models, model correspondences", and 42010 enumerates those
into seven element types whose clause number (`5.3`) is unverified — see
`architecture-description.md` §1's note. `architecture-description.md` §3
lists the same seven and names where each one lives; its fourth column is a
*status* ("added by this change",
"existed; now named and indexed"), **not** a conformance verdict. This table is
where the verdicts are, and it does not restate §3 — it names the clause, the
evidence and the reason a verdict is not "Yes". Where the two disagree about an
artifact's existence, §3 is wrong and this table is right, because this table is
the one re-read against the tree (§5).

| Element | Required | POOL's instance | Conforms? | Note |
|---------|----------|-----------------|-----------|------|
| Stakeholders | Yes | `stakeholders.md` §1, S-01…S-12 | **Partial** | Twelve rows, all present and all indexed from `architecture-description.md` §7 and from the four viewpoint entries that name them. But the register is authored by the maintainer alone: 42010 expects a stakeholder to be *represented*, and there is no working group, no nomination and no minute book behind any row. The overlay attacker (S-11, a negative stakeholder) is the one row no human signed. That is **D-5**. |
| Concerns | Yes | `stakeholders.md` §2, C-01…C-18; `spec/RUNTIME_INTEGRITY.md` §3, tenets T1–T8 | **Partial** | Eighteen concerns, each naming the viewpoint that answers it, and each closed in `stakeholders.md` §3 by something runnable or reviewable — that half is real and is the reason this is not lower. Neither series is traced from an elicitation record, so a concern's absence cannot be distinguished from a concern nobody asked about. The T-series predates the C-series and is the *binding* concern set: §3 of the spec accepts no change that violates a tenet. |
| Viewpoints | Yes | `viewpoints.md` §2, V-01…V-07 | **Yes** | Seven viewpoints, each with the concerns it frames, its model kind, its correspondence rules, construction steps and — the part most often missing — an explicit anti-claim (§2 of that file, and the closing subsection of each V-nn entry). 42020 clause 3.25 Note 2 states that an architecture view shall be governed by its viewpoint; `viewpoints.md` §4 makes the rule operational by refusing a new viewpoint for a concern already framed, and §4's closing count — all eighteen concerns framed at least once — is the precondition that rule requires. |
| Views | Yes | `overview.md` (V-01), `protocol-architecture.md` + its HTML edition (V-02), `traceability.md` (V-03), `quality.md` (V-06), plus `spec/PROTOCOL.md`, `spec/MIGRATION.md`, `spec/RUNTIME_INTEGRITY.md`, `spec/SECURITY.md`, `docs/linux-any-port.md` (V-04/V-05) and the seven workflows (V-07) | **Yes** | Every view is registered in `viewpoints.md` §3 with its viewpoint, model kind, machine-checkability and last-change date — **18 data rows, naming 19 distinct files** — three cells list two or three workflow paths each, so "rows" and "files" are not one number — which is what makes the "governed by its viewpoint" rule checkable. `architecture-description.md`'s artifact table — the unnumbered one under its
title, which §1's note heads — names the 42010 role of each one, so a view cannot be added without saying what it is. The two files deliberately outside the register are named there and justified. |
| Model kinds | Yes | `docs/architecture/model.toml`, `schema = "pool.architecture.v1"` (`model.toml:18`) | **Partial** | Exactly one model kind: a typed five-layer model, and it is the only one the file declares — `grep -n statemachine docs/architecture/model.toml` matches nothing on this tree. Its four sections are `[layers]` `:22`, `[mapping]` `:30`, `[edges]` `:87` and `[ports]` `:96`, so the claim is checkable against line numbers and not only against a grep that returns nothing. 42020 clause 3.13 Note 2 says a model should be governed by a *model kind* per 42010; POOL satisfies that for the one model it has. The gap is the absence of a second kind: `common/pool_state.c` implements a state machine and `spec/PROTOCOL.md` specifies a wire format, and neither is modelled in a kind that could be linted. The second kind is named here and in **D-3** and is not on disk, so the verdict is Partial against the tree rather than against an artifact expected later. That is gap **G-4** (`architecture-description.md` §8) and **D-3**. |
| Correspondence rules | Yes | CR-1 (source tree ↔ typed model), CR-2 (typed model ↔ linter tables), CR-3 (tenet/failure mode ↔ scenario), CR-4 (model ↔ TOML parse) — `architecture-description.md` §4 | **Partial** | Three of the four are machine-checked. CR-1 is checked by `scripts/check-architecture.sh` (exit 1 on drift, exit 2 on a coverage gap it could not resolve). CR-2 is checked by `scripts/check-model-consistency.sh`, whose four set-membership checks each run in both directions. CR-3 — the rule that binds a tenet or failure mode to exactly one traceability row naming a real scenario — **is linted and wired**: `scripts/check-traceability.sh` (exit 0/1/2) runs under `make trace` (`Makefile:57-58`) and as a named `kernel-build.yml` step. CR-4 is the one that is not: it is *stated* as a rule and *grepped* by line, but `scripts/check-model-consistency.sh` contains no TOML parse at all — only `toml_section()` at `:43-45`, a `sed` range scanner — so a duplicate key or a malformed section passes. That is **D-2**, and it is the residue of **G-1**. |
| Rationale | Yes | `decisions/ADR-0001…ADR-0006` (indexed at `architecture-description.md` §5 and in `decisions/README.md`'s index); `spec/RUNTIME_INTEGRITY.md` §3, tenets T1–T8 with a Rationale field each | **Partial** | Six ADRs, each naming the concern answered, the option taken, the alternatives rejected and the ISO clause that makes the decision architectural — more than most ADR logs carry — and `decisions/README.md` fixes the template, the four-value status vocabulary and the rule that a number with no file is a numbering error. **ADR-0006 is the rationale for the description itself**: why one description rather than three, why these seven viewpoints and no more, why no framework, and the four conditions under which a future maintainer chooses differently. 42020 clause 0.7 credits rationale as the basis "for decision makers … considering a range of options", and 4.4 requires a rationale for tailoring; both are now written down. What keeps this at Partial is the residue ADR-0006 names about itself: the *shape* is recorded and the *elicitation* is not — "why these eighteen concerns" is still answered by the register's own change log rather than by anything a reviewer could interview. |

**Summary of §2:** two Yes (viewpoints, views) and five Partial
(stakeholders, concerns, model kinds, correspondence rules, rationale). No
element is absent. Each Partial names the clause it is short against and
the artifact that would close it, so the count is a fact about this tree
and not a ranking. Of the two weakest — model kinds and the CR-4 parse — a
linter closed the third (**G-3**, CR-3) during the same branch, which is
the argument that the other two are closable rather than merely conceded.

## 3. Activity conformance (42020 clause 5)

42020 clause 5.1 Table 1 defines six architecture processes. POOL performs
four of them, performs one of those four only partly, and does not perform
governance and management as processes at all. "Performed by POOL?" below means
*performed by a named artifact or a CI job*, not "performed by someone
sometime".

| Activity | 42020 clause | Performed by POOL? | Evidence | Note |
|----------|--------------|--------------------|----------|------|
| Architecture governance | 6.4 (6.4.1 planning, 6.4.3 collection objectives, 6.4.5 compliance) | **No — collapsed** | Pull-request review; `.github/workflows/*.yml` as the compliance gate | There is no governance board, no charter (7.4.1c), no directives document and no forum (6.4.1i). The closest thing is 6.4.5b — "ensure that the architectures comply with external obligations and internal work practices" — which `.github/copilot-instructions.md` performs as a written work practice and `kernel-build.yml` enforces. A single maintainer is both authority and subject, so 6.4.5d's "appropriate authority … access directly an entity" is satisfied trivially. **D-6.** |
| Architecture management | 7.4 (7.4.1 planning, 7.4.2 monitoring, 7.4.5 effectiveness) | **No — collapsed** | `COMPLETION_PLAN.md`; `tests/.run.txt` (tracked, so a diff shows what changed) | No management charter, no management plan, no status report. `COMPLETION_PLAN.md` is a completion ledger and `tests/.run.txt` a result record; together they cover 7.4.5a's "monitor work performance" in the weakest available form. 7.4.5b "monitor effectiveness of the architecture management effort" is not performed by anything. **D-6.** |
| Architecture conceptualization | 8.4 (8.4.1 planning, 8.4.4 objectives and success criteria, 8.4.7 candidates, 8.4.9 relation to other architectures) | **Yes** | `spec/RUNTIME_INTEGRITY.md` §1 (threat model, problem space) and §3 (tenets T1–T8, the architecture objectives); `decisions/ADR-0001…0006` (candidate architectures and the options rejected for each); `quality.md` §1 (the quality model 8.4.4g names) | 8.4.4g — "develop a quality model that captures the relevant quality measures" — is 8.4.4 Note 1's named use of ISO/IEC 25010, and `quality.md` is that quality model. 8.4.7c "identify and characterize the tradeoffs" is carried by each ADR's *Alternatives rejected* section rather than by a tradespace analysis, which POOL does not perform (see `viewpoints.md` V-06, "does not rank the characteristics"). |
| Architecture evaluation | 9.4 (9.4.1 planning, 9.4.3 criteria, 9.4.5 measurement, 9.4.7 assessment, 9.4.8 characterization, 9.4.10 results) | **Yes** | `architecture-description.md` §6 names the evaluator, criteria, method, frequency and result record; `tests/features/*.feature` (14 files, 261 `Scenario:` lines) and the six C unit binaries under `tests/unit/` are the method; `.github/workflows/kernel-build.yml`, `tests.yml`, `behavioural-tests.yml` are the evaluator | 9.4.3a's "relevant mandates and imperatives, including relevant policies and standards" is satisfied by the fixed cipher suite policy in `.github/copilot-instructions.md` and the RFC/FIPS references in `iso-references.md`. 9.4.8g — "determine where the architecture(s) fail to meet objectives" — is `architecture-description.md` §8, gaps G-1…G-6, with G-7 onward in `quality.md` §6, which runs to **G-18** and whose first two members are the measurement-apparatus half D-7 records. That is the strongest single piece of conformance in this description: an evaluation that reported no gaps would not be an evaluation. 9.4.10l "archive report" is `COMPLETION_PLAN.md`. What 9.4.5a's *scales and weights* would add is absent and permitted absent by 9.4.5 Note 2 — **D-7**. |
| Architecture elaboration | 10.4 (10.4.1 planning, 10.4.3 viewpoints, 10.4.4 models and views, 10.4.6 assessment) | **Yes** | `viewpoints.md` §2 (viewpoint identification, 10.4.3a) and §3 (view register with model kind, machine-checkability and date, 10.4.4/10.4.6); `model.toml` and its three linters (10.4.4 models) | 10.4.6c5 — "assess whether architecture views are consistent with the selected viewpoints" — is performed by `viewpoints.md` §3's register, which is the only place a view's viewpoint is declared. 10.4.3 Note 3 suggests nominating extensively developed viewpoints for enablement; `viewpoints.md` §4 does that by rule. The gap is 10.4.1f's "tools": the elaboration tooling is three shell scripts and `sed`, chosen because the kernel-build CI image has no TOML parser (the header of `scripts/check-model-consistency.sh` says so, and the absence it describes is why CR-4 fails — **D-2**). |
| Architecture enablement | 11 (11.4.4 acquire/develop/establish, 11.4.5 deploy) | **Partial** | `docs/architecture/model.toml` (the schema, 11.4.4k); `scripts/check-architecture.sh`, `scripts/check-model-consistency.sh` and `scripts/check-traceability.sh` (the deployed enablers); `viewpoints.md` §1 (the terms of art, an enabling library item); `decisions/README.md` (a work-product template) | 11.5's work-product list is not met: there is no enablement plan, no status report, and no catalog of enabling capabilities/services/resources. The three key enablers of 5.5 — the architecture **repository**, **library** and **registry** (terms at 42020 3.19, 3.10, 3.18) — are one git tree, which is **D-4**. 5.5's Note on enabling capabilities names "procedures, methods, tools, frameworks, architecture viewpoints, work product templates, … reference models"; POOL has viewpoints, templates and tools, and no framework. |

**The honest reading.** POOL performs conceptualization, evaluation and
elaboration, and performs them in a way that leaves artifacts — which is what
makes the claim checkable rather than asserted. Enablement is real but small:
the enablers are a typed model, three linters, a viewpoint catalogue and an ADR
template, and the repository/library/registry triad of 5.5 is a git tree.
Governance and management are not processes here; they are one person reviewing
a pull request. Claiming full conformance to 42020 would require declaring all
six processes and demonstrating conformance to outcomes, activities or work
products (42020 4.3). POOL declares four, claims conformance to *activities*
for the three that are complete, and claims nothing for the other two.

## 4. Non-conformances and departures

Each item: what the standard asks, what POOL does, why, and the clause. The
G-numbers cross-reference the gap table at `architecture-description.md` §8;
the two lists must never disagree, and §5 rule 6 names the rule that keeps them
aligned. **The D-numbers are stable.** Renumber or reorder this list and the
D-ids travel with the items; a citation into this file from another document
quotes a D-id, not a position.

1. **D-1 — CR-3 is stated, linted and wired; what remains open is the gate's
   own reach.** 42020 8.4.8 l) wants a description's models and their
   correspondences *stated* so that one model's elements can be checked against
   another's; stating them is the cheaper half. 42010's own clause number for
   the correspondence-rule element (`5.3`) is unverified — §1's note in
   `architecture-description.md`. CR-3 is stated (`architecture-description.md` §4), is checked
   by `scripts/check-traceability.sh`, which enforces three rules and prints
   the counts behind its verdict so that a matcher that stops matching goes red
   rather than green, and is now a **CI obligation rather than a local habit**:
   `make check` runs it (`trace`, `Makefile:57-58`, and in `check:` at
   `Makefile:40`) and `kernel-build.yml` runs it as a named step, "Traceability
   correspondence check (scripts/check-traceability.sh)", after the
   "Architecture layering check" and "Model consistency check" steps. Its own
   anti-vacuity line, measured over this tree, is the evidence:
   *39 scenario citations checked across 36 traceability rows; 36 `RT-` ids
   named in `spec/RUNTIME_INTEGRITY.md`; 261 scenario titles across 14 feature
   files; 0 drifts, exit 0.* **G-3**, clause 42020 9.4.8 (characterize based on
   assessment). Two things remain open and are not covered by "closed". The
   first is the gate's reach: its rule 2 compares only ids labelled `RT-…`, so
   a *tenet* row (T1–T8) or an implementation row (`P0-*`, `P3-*`) citing a
   second id in the same row is not a failure, and nothing compares a row's
   failure mode with the steps under the scenario it names — a row may cite a
   scenario that exists and still cite the wrong one. `traceability.md`'s
   "Coverage rule" records both as the narrower reason **G-3** is closed rather
   than absent, which is also the answer to the question a green gate raises:
   three gates pass on this tree and none of them reads a verdict in this file.

2. **D-2 — CR-4 is stated and grepped, but nothing parses the file.**
   `architecture-description.md` §4 declares CR-4 ("`model.toml` must be a
   valid TOML document") and says `scripts/check-model-consistency.sh` "now
   parses the file before grepping it". It does not. The script's only reader of
   `model.toml` is `toml_section()` at `:43-45` — the `sed` range scanner, and
   the three lines are the whole function. That citation was re-read against the
   definition rather than against the previous draft's copy of it, and it
   stands; the "off by one" correction an earlier revision made here is
   withdrawn. The function extracts a section's lines; the four checks below it
   are set-membership over extracted paths, so a **duplicate key** — the exact
   defect CR-4 exists to catch — is invisible to all four. CR-2's own header
   says the linter "must run in the minimal kernel-build CI image, with no
   Python and no TOML parser", so the parse has to be *added*, not assumed.
   Clause 42020 8.4.8 l)'s "model correspondences" — 42010's own number for
   the element, `5.3`, is unverified; the second half of **G-1**.
   `quality.md` §6's G-1 row already records this split: the duplicate keys that
   made the file invalid are gone, and the parse that would prove they stay gone
   does not exist. What makes it a *residue* rather than an open gap is that the
   mechanism beside it now exists: `scripts/check-traceability.sh` is the third
   linter on the tree and it closes **G-3**, so the counter-argument "the gates
   are shell scripts with no parser" has already been answered once, in this
   branch, for a different rule. The parse CR-4 needs is the smaller half of
   the same problem, and `quality.md` §6's G-1 row records the split without
   claiming it is cheap.

3. **D-3 — One model kind, where a second would make a failure mode lintable.**
   42020 8.4.8 f) 1) asks for *model kinds* among the enablers a description is
   built with; POOL names one,
   `pool.architecture.v1`, and that satisfies the element. It does not satisfy
   the useful part, which is 42020 3.13 Note 2's idea that a model kind governs
   what a model may claim: `common/pool_state.c` implements a state machine that
   failure mode RT-S05 is about, and nothing in the description models it, so
   RT-S05's verification rests on a BDD scenario rather than on a table.
   **G-4**, clause 42020 8.4.8 f) 1); 42010's number for the element (`5.3`) is
   unverified. Not yet done, not decided against —
   and the artifact named for it, `pool.statemachine.v1`, is not in
   `model.toml`, which holds four sections — `[layers]` `:22`, `[mapping]`
   `:30`, `[edges]` `:87`, `[ports]` `:96` — and one schema at `:18`.
   ADR-0006's "a future maintainer chooses differently when" list is where the cheaper alternative is recorded: a second
   *consumer* of the description asks for a second model kind, not a second
   description, and that is the cheapest way to be wrong about the scope.

4. **D-4 — No architecture repository, library or registry beyond the git tree.**
   42020 5.5 and Annex F treat the repository (3.19), library (3.10) and
   registry (3.18) as *the key enablers*, and 11.4.4c–f asks for all three with
   access controls. POOL has one git tree that is all three: history is the
   audit trail, `docs/architecture/` is the library, and
   `architecture-description.md` §3 plus `viewpoints.md` §3 are the registry.
   **No G-number** — this is a size argument, not a defect. 42020 4.3 Note 2
   anticipates exactly this: some users achieve the objectives "without
   implementing all of the activities or delivering all the work products".

5. **D-5 — No stakeholder-representation process.** 42020 8.4.3 f) asks the
   architect to *"Identify stakeholders and their concerns corresponding to each
   of these problems and opportunities"*, and 9.4.3 b) asks the evaluator to
   *"Identify relevant stakeholders and their concerns for the architecture(s)
   being evaluated"*; 42010 expects a stakeholder to be identified *for* the
   description, under a clause number that is unverified. POOL's register is
   authored by the maintainer, with no working group, no interview and no
   sign-off; the adversary row (S-11) is the one concern source no human
   represents. **G-2** covers the *absence* of a register (closed); the *process*
   behind it stays open. Clause 42020 8.4.3 f), 9.4.3 b).

6. **D-6 — Governance and management are collapsed into pull-request review.**
   42020 clause 6 wants directives, forums and a responsibility matrix
   (6.4.1d–j); clause 7 wants a charter (7.4.1c), a management plan and
   effectiveness monitoring (7.4.5b). POOL has a written work practice
   (`.github/copilot-instructions.md`), a completion ledger
   (`COMPLETION_PLAN.md`) and a tracked result file (`tests/.run.txt`).
   Clause 42020 6.4, 7.4; related to **G-5** (42020 6.4.5, "monitor and assess
   compliance with governance directives and guidance"), which is **open in both
   halves**: governance as a process, and the *duplicate-entry* case, which
   **D-2** records as invisible to CR-2's four set-membership checks rather than
   closed by its two-directional tie-break. The duplicates themselves were
   removed from the tree by hand — the fix, not the enforcement. The
   departure is deliberate: a governance board over a single-maintainer protocol
   would be a board of one, and `viewpoints.md` §4's rule — a viewpoint is added
   only when a concern has no viewpoint — is the directive the board would have
   written.

7. **D-7 — The quality model is a mapping, not a measurement framework.** 42010
   (clause number unverified) and 42020 E.6.5 describe SQuaRE as a framework
   that connects quality
   characteristics to measures, measurement functions and methods
   (ISO/IEC 25020 in E.6.5.5). `quality.md` maps 25010 characteristics to POOL
   measures and names the ones POOL does not measure, but it carries no
   measurement functions, no scales and no weights — 42020 9.4.5a's scales and
   weights are absent, which 9.4.5 Note 2 explicitly permits. Clause 42020
   E.6.5, 9.4.5. This departure is **partly closed**: the evaluation *approach*
   gap (**G-6**, 42030 5.3) is closed by `architecture-description.md` §6, and
   the measurement-apparatus residue is numbered and open in `quality.md` §6 as
   **G-7** (no ISO/IEC 25020 measure element is formally specified — three of
   25020's four required columns per row) and **G-8** (no numeric quality scale,
   so "regression" has no threshold). Naming only G-6 here would understate the
   residue, which is why G-7 and G-8 are named.

8. **D-8 — 42030 is cited by a title that differs from 42020's bibliography.**
   `architecture-description.md` §2 cites ISO/IEC/IEEE 42030:2019 as
   architecture *evaluation*; 42020's own Bibliography entry [30] titles it
   *Enterprise, systems and software — Architecture evaluation framework*.
   `iso-references.md` §1 records both and says which one this repo means. A
   citation that names a standard by a title no edition carries is a small
   non-conformance of the description against itself, so it is listed rather
   than fixed silently.

9. **D-9 — Three terms of art have no verified clause number.** *Model kind* and
   *correspondence rule* are 42010 terms that 42020 clause 3 does not define
   (3.13 Note 2 refers the reader to 42010, and 42010:2022's own numbering is
   not in this workspace); *rationale* is a 42010 term that 42020 0.7 supports
   without defining. `viewpoints.md` §1 marks all three rather than guessing a
   number, and its closing note says so: *"Terms that could not be sourced
   here."* This description does the same. 8.4.8 l)'s requirement that the
   element types be carried is met by POOL's artifacts regardless of
   whether the term's clause number can be verified from a copy of the standard
   on disk — but a description that cites its own vocabulary's clause numbers
   from memory has one fewer checkable claim than it appears to.

## 5. How conformance is kept

Conformance is a claim about files, so it is kept by the commands that read
those files. Run these before pushing, in this order — the cheapest and most
structural gate first, so an already-drifting tree fails on the drift with the
most actionable message:

```sh
bash scripts/check-architecture.sh        # CR-1: exit 1 drift, exit 2 a gap it could not resolve
bash scripts/check-model-consistency.sh   # CR-2 + CR-4-by-grep: exit 1 divergence between model and linter
bash scripts/check-traceability.sh        # CR-3:  exit 1 a correspondence failure, exit 2 nothing parsed
```

All three are `make check` targets: `arch` (`Makefile:49-50`), `model` (`:53-54`)
and `trace` (`:57-58`), with `check: arch model trace unit exporter` at `:40`.
A gate that only a person remembers is not a gate —
`spec/RUNTIME_INTEGRITY.md` §2.5 records exactly that failure for the drift
linter, which sat in the tree with no job and no target until a comment in
`kernel-build.yml` explained how the drift it was supposed to catch survived.
The same reasoning is why all three are CI steps now.

All three run in CI as named steps of `kernel-build.yml` — "Architecture
layering check (scripts/check-architecture.sh)", "Model consistency check
(scripts/check-model-consistency.sh)" and "Traceability correspondence check
(scripts/check-traceability.sh)" — and the workflow's `paths:` filters carry
`docs/architecture/**`, `tests/features/**` and the script paths of all three
(`kernel-build.yml:6-35`), so an edit to the model, to the matrix or to a
scenario title re-runs the gate that reads it. That last is the specific gap
**D-1** was recording: `docs/architecture/**` alone already caught an edit to
`traceability.md`, but not an edit to a `Scenario:` line, and the gate reads
both sides.

What is *still* not wired is recorded in `quality.md` §5, and it is worth naming
here rather than leaving to that file: no workflow lints the bash of the three
gates themselves, and no workflow runs a coverage collector, a sanitizer or a C
static analyser. The behavioural suite runs separately (`tests.yml`,
`behavioural-tests.yml`) and its own header records the failure mode it was built
to prevent: a green run with 255 undefined scenarios.

**The rules that must change together.** These are the correspondences a
future edit can break, in the order they are most likely to break:

1. **A new layer, mapping or port** → `docs/architecture/model.toml` *and* the
   `RANK`/`MAPPING`/`PORTS` tables in `scripts/check-architecture.sh`, in the
   same commit. CR-2 fails otherwise, in both directions.
2. **A new tenet or failure mode** → `spec/RUNTIME_INTEGRITY.md` §2, a
   scenario in `tests/features/`, and a row in `traceability.md` — three files
   in one change set. This is CR-3, and `scripts/check-traceability.sh` now
   enforces it in the direction that has teeth (an id the spec names and the
   matrix omits) and in the direction that catches a dangling citation (a
   back-ticked scenario title no `Scenario:` line carries). What it does *not*
   enforce is the third half — that the scenario it names is the scenario that
   *tests the row's failure mode*; see **D-1**.
3. **A new view** → a row in `viewpoints.md` §3 with its viewpoint, model
   kind, machine-checkability and date. A view missing from that register is a
   view nobody governs, which is the concrete failure of 10.4.6c5.
4. **A new concern** → a `C-nn` row in `stakeholders.md` §2 naming the
   viewpoint that answers it, or a new viewpoint in `viewpoints.md` §2 with
   all six catalogue columns. `viewpoints.md` §4 rule 1 refuses a viewpoint
   for a concern already framed.
5. **A new architecture decision** → `decisions/ADR-nnnn-*.md` from the
   template in `decisions/README.md`, indexed in `architecture-description.md`
   §5 *and* in `decisions/README.md`'s own index. Two indexes, one log;
   `decisions/README.md` names both directions of failure — "a number with no
   file is a numbering error; a file with no number is unindexed". The rule was
   broken once on this branch and is now the recorded instance: **ADR-0006**
   was written and accepted with a row in neither index, and
   `decisions/README.md`'s own change log says so. A rule the log had to record
   its own violation of is a rule that works, so it is left in force.
6. **A new gap** → numbered from **G-7** onward in `quality.md` §6 (which now
   runs to **G-18**) and cross-listed here in §4, so the G-1…G-6 table at
   `architecture-description.md` §8 and this file's §4 never disagree. The
   rule is: *a gap appears in exactly one gap table and is cross-referenced by
   number everywhere else.* A departure gets a **D-n** id the first time it is
   written and keeps it forever, so a citation into this file does not move
   when the list is reordered.
7. **A verdict in §2 or §3** → the artifact it cites. A verdict that names a
   file must be re-read against that file; §6 is where a change of verdict is
   dated, because an undated conformance claim cannot be re-checked.

**What re-establishes the claim.** Re-reading §2 and §3 against the tree,
because the tables above are the only place a verdict is asserted. A verdict
that outlives its evidence is the specific non-conformance this file exists to
prevent — the same failure `spec/RUNTIME_INTEGRITY.md` §2.5 records for the
drift linter that sat in the tree unwired until a comment in `kernel-build.yml`
explained how the drift it was supposed to catch survived. Two sentences in
this file were caught that way on 2026-12-08 and are recorded in §6: one that
said a table it no longer agreed with carried "the same verdicts", and one
whose arithmetic — "three of the seven are complete, three are partial and one
is partial" — summed to seven while the table it summarised held two.

## 6. Change log

Newest first. A conformance claim that is not dated cannot be re-checked.

### 2026-12-08 (fifth pass) — the clause numbers this file asserts

This pass applied one rule tree-wide, the rule ADR-0003's Decision states as
its own rule 1: *a clause whose number came from a secondary source is marked
**not independently verified** rather than silently asserted.* No 42010 text is
on this machine — the store holds 42020:2019's 133 clause files and nothing
else — so every 42010 clause number in `docs/architecture/` is carried from a
secondary account. The rule and the full list of numbers it covers are
recorded in `architecture-description.md` §1's note, which is now the single
home for them.

- **Every `42010 5.3` in this file is gone, re-pointed rather than marked.**
  Each one was load-bearing for a claim a verified 42020 clause already makes:
  §1 and §2's seven element types and §2's heading are **8.4.8 l)** ("Develop
  an architecture description consisting of relevant viewpoints, views, models,
  model correspondences"), **D-1** and **D-2**'s correspondence rules are the
  same clause, **D-3**'s model kinds are **8.4.8 f) 1)**, **D-5**'s
  stakeholders are **8.4.3 f)** and **9.4.3 b)**, and **D-9**'s element types
  are **8.4.8 l)**. Where a 42010 number still carries the claim it is marked
  inline (`architecture-description.md` §1's note, and **D-7**).
- **42010's subtitle was wrong.** This file, like `architecture-description.md`,
  gave 42010 42020's subtitle. 42020's Bibliography entry [29] titles 42010
  *Systems and software engineering — Architecture description*, and 42020's
  own running head is *Software, systems and enterprise — Architecture
  processes*. Both are now correct.
- **A quotation was attributed to the wrong standard.** `architecture-description.md`
  presented "coincident collections of models, methods, descriptive
  technologies and views…" as what 42020's 3.5 says. 42020 3.5 on disk reads in
  full: *"work product (3.26) used to express an architecture (3.3)"*, sourced
  `[ISO/IEC/IEEE 42010:2011, 3.3, modified]`. The long formulation is 42010's,
  from a secondary account, and the word "coincident" appears nowhere in 42020's
  text.
- **D-6 now agrees with D-2.** D-6 said **G-5**'s duplicate-entry case was
  "closed … by CR-2's two-directional tie-break"; D-2, in the same file, says a
  duplicate key "is invisible to all four" of CR-2's checks, and
  `quality.md` §6's G-5 row says **open**. D-6 was the outlier and is now the
  conforming one. **D-2's** verdict is unchanged.
- **D-8 and D-9 are untouched.** Both were re-read against the tree and both
  still hold: D-8's claim about `iso-references.md` §1 and D-9's claim about
  42020 3.13 Note 2 are true as written. They are cited here by D-id, not by
  line, because both files grow every session.
- **`architecture-description.md` §8's G-1 and G-5 dispositions changed, and
  D-6 moved with them.** G-1 was "closed by this change" and is now **half
  closed** — the file is fixed and the parse that would prove it stays fixed
  is not — which is the split **D-2** already recorded. G-5 was "closed by this
  change (CR-4)" and is now **open**, for the reason D-2 gives. Both now agree
  with `quality.md` §6, which is the other half of §5 rule 6's "a gap appears
  in exactly one gap table".
- **§2's Views row cited a §0 that does not exist.** `architecture-description.md`
  has no numbered §0; the artifact table is the unnumbered one under its title.
- **§6's first-pass entry no longer cites a line number**, per §5 rule 6: it
  cited `architecture-description.md` "§10 (line 213)", and §10 has moved since.
  ADR-0006's two "§1 (lines 27–43)" citations were replaced the same way.

### 2026-12-08 (fourth pass) — the citations this file makes about other files

The pass below re-read this file's own verdicts. This one re-reads the
citations it makes *about* other files, which is where the staleness was:
a line number is a claim about a file nobody re-opens until it breaks.

- **`viewpoints.md` §3's register holds eighteen rows, not seventeen.** §2's
  Views row said "seventeen rows"; the register's data rows count **eighteen**
  (20 `^|` lines less the header and its separator), and rows and files are not
  the same number — several rows carry more than one view file in a single
  cell. The cell now says so. The two Yes / five Partial verdict is untouched:
  the count is not what the verdict rests on.
- **`kernel-build.yml:6-35`, not `:6-34`.** The push `paths:` filter is :6-19
  and the pull-request one is :22-35, so the span that covers both is `:6-35`.
  §5 quoted the shorter one, which stopped describing the workflow the moment
  the second filter was added.
- **`Makefile:49-50`, `:53-54`, `:57-58`.** Those are the `arch:`, `model:` and
  `trace:` recipes; §5 cited each one *including* its `.PHONY` line, which is a
  claim about where a stanza starts rather than about the recipe it names.
  `:40` (`check: arch model trace unit exporter`) was already right and is
  unchanged.
- **`quality.md`'s G-14 total is 589 lines, not 591.** The three gate scripts
  are 284 + 182 + 123 lines. The two-gate total the same bullet argued against
  was **467** (284 + 183 — the model linter's own pre-branch length, not a
  current measurement), not a second 591 — a bullet that corrects one number
  by reciting the same wrong one twice is precisely the failure this entry
  exists to close. G-1's `toml_section()` citation is `:43-45`, and D-2 no
  longer claims the citation "is off by one": `:43-45` was right.

Four `### 2026-12-08 (third pass)` entries recorded above as distinct passes
were one pass written four times, each reciting the same corrections: CR-3
wired, D-1's counts quoted rather than measured, `model.toml:19` is `:18`, the
`toml_section()` citation moved, ADR-0006 on disk and indexed in both indexes,
§2's summary arithmetically confused, `quality.md` moved with it. They are now
the single "self-consistency sweep of this pass" entry, because a change log
that records the same correction four times is a change log nobody can read.

### 2026-12-08 (third pass) — the artifacts moved under the statement

Every claim below is a fact about a file that changed after the second pass, not a
re-reading of a verdict.

- **ADR-0006 is on disk.** §2's Rationale row said an ADR for the description's own
  scope "was commissioned for this branch and was not on disk"; it is, and it is
  Accepted. The row now says what ADR-0006 answers and what is *still* missing —
  a rationale for the seven viewpoints and no more. §3's conceptualization row cited
  `ADR-0001…0006` and cites `ADR-0001…ADR-0006`. The count in §2's cell is six
  ADRs, not five.
- **The CR-3 gate is wired into `make check`.** `arch`, `model` and `trace` are its
  three targets. **D-1** and §5 both said the gate was "not yet wired into
  `make check`"; that is no longer true and both say so now. What *is* still true,
  and is the only open half, is that no workflow names the gate, so an edit to
  `traceability.md` alone does not re-run it.
- **`toml_section()` is at `:43-45`, not `:46-50`.** Three citations (§2, §4, §6)
  carried the stale range. The claim those citations support — that CR-2 has no
  TOML parse, only a `sed` range scanner — was re-checked and stands, so **D-2**
  keeps its verdict and loses its stale line numbers.

### 2026-12-08 (third pass) — every conditioned verdict re-read against the tree

The second pass above closed what the tree had already done and left four
claims in the conditional tense — "was commissioned for this branch and had not
landed", "had not landed in the `Makefile` when this section was re-read". Those
are now resolved against the files, and three of them resolve *for* the tree.
Recorded here rather than edited silently, because §5 rule 7 makes a verdict's
citation part of the verdict.

- **The CR-3 gate is wired.** It is `make trace` (`Makefile:57-58`) and part of
  `make check` (`:40`), and it runs in `kernel-build.yml` as "Traceability
  correspondence check (scripts/check-traceability.sh)" after the two model
  gates. `tests/features/**` and all three script paths joined both `paths:`
  filters, so an edit to a `Scenario:` title re-runs the gate that reads it.
  **D-1** keeps its number and its subject but not its content: what remains
  open is the gate's *reach*, not its wiring. Its measured line is re-quoted
  from a run over this tree — 39 citations across 36 rows, 36 spec `RT-` ids,
  261 scenario titles in 14 feature files, 0 drifts, exit 0 — and the second
  pass's "65 rows / 62 citations" is corrected to the measured 36 / 39.
- **§2's Rationale row now cites ADR-0006, and stays Partial.** The row cited
  `ADR-0001…ADR-0005` and said the scope ADR "was commissioned … and was not on
  disk". It is on disk, accepted, and indexed in both places §5 rule 5 names.
  The element does not move to Yes, because the ADR states its own residue:
  it supplies the *shape* of the description, not an elicitation record, so
  "why these eighteen concerns" is still answered by `stakeholders.md` §4's
  change log. `quality.md` §4's "Documented failure modes" row and `quality.md`
  §6's **G-3** row were aligned to the same measurement in the same pass.
- **§2's Model-kinds row now says what the tree holds.** `pool.statemachine.v1`
  is not in `model.toml`; the word occurs nowhere in it and `schema`
  (`model.toml:18` — the row cited `:19`) is the one kind the file declares.
  The verdict stays Partial and the reason is the artifact being owed, not the
  element being unmet. **D-3** carries the same correction plus ADR-0006's
  second-consumer clause, which is the cheaper way to be wrong about scope.
- **§2's summary counted the wrong things against itself.** It said the two
  weakest Partials were "the two a linter would close, and one of them (G-3,
  CR-3) was closed by a linter" — G-3 is the *correspondence-rules* half of a
  third Partial, not one of the two named. The summary now reads the count
  against the pattern it shows: three of the five Partials close by artifact,
  two are owed artifacts.
- **§3's conceptualization row cites six ADRs**, not five, alongside the
  range fix. The element count in §2 is unchanged at two Yes and five Partial.
- **`quality.md` moved with this file, in the same pass.** §4's "Documented
  failure modes" row now quotes the CR-3 gate's verdict line rather than
  asserting "36 … asserted — CR-3 is hand-reviewed"; §6's **G-4** is
  re-worded against `model.toml` as it stands; and §5 and §6's **G-14** correct
  the bash total from 467 across two gates to **589 across three** — the third
  being `scripts/check-traceability.sh` (123 lines), which this branch added
  and which no count in that file had seen. A file that cites a line number per
  measure is also the file where a stale count is most visible.
- **What did *not* change, and why.** **D-2** (CR-4) is untouched by this pass:
  `scripts/check-model-consistency.sh` still contains no TOML parse, only
  `toml_section()`, so the duplicate-key case survives. **D-4** through **D-9**
  are untouched. No verdict moved from Partial to Yes anywhere in §2, which is the
  test of whether this pass was a truth-sweep or an optimist's read of the
  tree.

### 2026-12-08 (third pass) — a self-consistency sweep of this pass

The pass above was a truth-sweep and it moved real verdicts. This entry
records what the same tree did to the *citations and counts* the sweep
itself used, checked by re-reading every `file:line` and every number the
pass inserted rather than by trusting them. Two of the three line
citations were right and one was stale, and one of the counts was a
recital.

- **CR-3 is wired, and this file said it was not.** `make trace` exists
  (`Makefile:57-58`) and `check:` depends on it (`Makefile:40`);
  `kernel-build.yml` has a named "Traceability correspondence check
  (scripts/check-traceability.sh)" step, and both `paths:` filters carry all
  three gate scripts and `tests/features/**`. §5's two paragraphs and D-1's
  first open item were written against a tree where the gate was a local
  habit; both now describe a CI obligation. D-1 keeps the two items still open
  and drops the third, which had gone stale inside the same branch.
- **D-1's counts were quoted, not measured, and are corrected here.** It read
  *65 traceability rows* and *62 scenario citations*. The gate's own verdict
  line over this tree is *39 scenario citations across 36 `RT-` rows; 36 `RT-`
  ids in `spec/RUNTIME_INTEGRITY.md`; 14 feature files; 0 drifts*, and
  `grep -cE '^\|[[:space:]]*RT-' docs/architecture/traceability.md` is 36. A
  count that is recited from the previous draft is the same failure as a
  verdict that outlives its evidence.
- **`model.toml:19` is `model.toml:18`.** The file is 110 lines; its only four
  sections are `[layers]` (22), `[mapping]` (30), `[edges]` (87) and
  `[ports]` (96), and `schema = "pool.architecture.v1"` is line 18. §2's Model
  kinds row.
- **The `toml_section()` citation moved the other way too.** §2 and D-2 both
  cited `:46-50`; the function is
  `scripts/check-model-consistency.sh:43-45`, three lines of `sed`. Corrected
  here and in `quality.md` §6's G-1 row. A later pass "corrected" it a second
  time to `:44-46`, on the grounds that it had read the definition rather than
  the citation; that was wrong and is withdrawn — `:43-45` *is* the definition,
  and the comment block above it is not part of it.
- **ADR-0006 is on disk and indexed in both indexes**, at
  `architecture-description.md` §5 and in `decisions/README.md`'s index.
  §2's Rationale row therefore no longer says a scope ADR "was not on disk at
  the time of writing"; it says what ADR-0006 records and names the residue
  that keeps the verdict at Partial. Both `ADR-0001…ADR-0005` ranges in §2 and
  §3 are now `…ADR-0006`, and "Five ADRs" is six.
- **§2's summary sentence was arithmetically confused.** It called model kinds
  and the CR-4 parse "the two weakest … a linter would close" and then said one
  of them (**G-3**, CR-3) was closed — G-3 is CR-3, which is neither of those
  two. It now separates what the linter closed (CR-3, G-3) from what it has not
  (the CR-4 parse, D-2; the second model kind, G-4/D-3).
- **`quality.md` moved with it.** §6's G-3 is closed by the linter and G-4 is
  re-worded against the tree; §4's "Documented failure modes" row is measured
  rather than asserted; G-14's bash total is the three gates' **589 lines** (284 +
  182 + 123), not the two gates' 467; G-1's `toml_section()` citation is `:43-45`.

### 2026-12-08 (second pass) — the statement re-read against the tree

A full truth-sweep of §1–§5 against every artifact the file cites. Recorded
here rather than edited silently, because the verdicts moved.

- **CR-3 is linted; the file said it was not.** `scripts/check-traceability.sh`
  now enforces scenario existence, one row per `RT-` id and spec→matrix
  coverage, and prints its counts. §2's Correspondence-rules row, §5's command
  block, §5's rule 2 and **D-1** all changed. The gate's measured coverage is
  quoted in D-1 rather than restated: 261 scenario titles / 14 feature files /
  65 rows / 36 RT ids / 62 citations. *(Superseded: the third pass measures
  36 rows and 39 citations, so the counts above are this pass's record and not
  a claim about the tree.)*
- **The three-of-four claim survived for a different reason.** §2 previously
  said three of four rules were machine-checked and CR-3 was the exception. It
  is now CR-4: `scripts/check-model-consistency.sh` contains no TOML parse, only
  `toml_section()` at `:43-45` — the three-line `sed` scanner, which is the
  whole function — so the duplicate-key case CR-4 exists for is invisible to
  it. That is a new departure, **D-2**, and it is the residue of
  G-1 — `quality.md` §6 had already recorded the split, so this file was the one
  that was wrong, not the tree.
- **§2's summary contradicted itself and §1 contradicted the table.** The
  summary read "three Yes … four Partial (… five Partial against two Yes)" and
  §1 read "three complete, three partial and one partial", against a table
  holding two Yes and five Partial. Both now say two and five.
- **§2 no longer claims `architecture-description.md` §3 carries verdicts.**
  §3's fourth column is a status ("added by this change"), not a conformance
  verdict. The table's lead-in now says so and names which of the two files
  wins on a disagreement about existence.
- **Departures carry stable ids.** §4 was renumbered from eight items to nine
  (CR-4 became its own item, D-2) and each item is labelled **D-n** so a
  cross-reference into this file survives the renumbering. Two citations into
  this file were affected: `iso-references.md` §4's TOML row cites "D-7" for
  the CR-4 departure, which is now **D-2**; that row's own text ("the linter has
  no TOML parser and reads it with `sed`") is correct and was left alone.
- **§4's D-7 names G-7 and G-8.** It previously closed the departure at G-6.
  The evaluation-approach half *is* closed; the measurement-apparatus half is
  `quality.md` §6's G-7 (no 25020 measure element) and G-8 (no numeric scale),
  and saying only "closed" understated it.
- **D-9 says three terms, not two.** *Rationale* has no clause number either,
  only 42010's ownership of the term, as `viewpoints.md` §1's closing note
  states. The departure was counting two and describing three.
- **Counts corrected throughout §3.** The enablers are three linters, not two;
  the elaboration tooling is three shell scripts; the feature-file and unit-test
  counts are stated as measured (14 files, 261 scenarios, six C unit binaries)
  rather than as "14 files and 6".
- **Blockquote and §1 arithmetic.** The lead-in said "three of the six
  architecture processes are performed, two are collapsed into pull-request
  review, and the sixth is reduced to two shell scripts" — three plus two is
  five, not six, and the "sixth" is enablement, which is performed as Partial.
  It now says four performed, one of them Partial, two collapsed.
- **§5 gained a seventh rule** (a verdict changes with the artifact it cites)
  and the D-id rule inside rule 6. §5's command block lists all three gates in
  run order and names what is *not* wired: no `trace` Makefile target and no CI
  step for the CR-3 gate at the time of writing.
- **Conditioned verdicts are named, not deferred.** Model kinds and Rationale
  stay Partial because a second model kind (`pool.statemachine.v1`) and an ADR
  for the description's own scope had been commissioned on this branch and were
  not on disk when the table was re-read. A verdict that anticipates an artifact
  which does not exist yet is the same failure as one that outlives its
  evidence, so each says so in the row.

### 2026-12-08 — first conformance statement

- `conformance.md` added; `architecture-description.md` §10 points
  here from the description index. *(The line number this entry used to carry,
  213, was a claim about a file that has since grown; §10 now begins at 318 and
  the entry cites the section only, which is the rule §5 rule 6 asks for.)*
- Claim: conformance of the architecture **description** to ISO/IEC/IEEE
  42010:2022 at the level of a conforming architecture description, all seven
  element types carried — the clause number this entry cited for that
  requirement, `42010 5.3`, is unverified, and the fifth-pass entry above
  re-points it at 42020 8.4.8 l); ISO/IEC/IEEE 42020:2019 followed as a
  process reference model with **tailored conformance** (42020 4.4) over
  three declared processes — conceptualization, evaluation, elaboration —
  claiming conformance to *activities*, and enabling claimed as Partial.
- Verdicts recorded: elements — viewpoints Yes, views Yes, stakeholders
  Partial, concerns Partial, model kinds Partial, correspondence rules
  Partial, rationale Partial. Activities — conceptualization Yes, evaluation
  Yes, elaboration Yes, enablement Partial, governance No (collapsed),
  management No (collapsed).
- Eight departures listed in §4, cross-referencing **G-1…G-6** from
  `architecture-description.md` §8. G-1, G-2, G-5 and G-6 are recorded there
  as closed by the same change; G-3 (CR-3 hand-reviewed) and G-4 (one model
  kind) remain open and are the two a linter would close.
- `stakeholders.md`, `quality.md` and `decisions/` are named here as the
  instances of the elements they carry. Where a file was not yet on disk at
  the time of writing, the verdict is Partial and the reason is stated in the
  table rather than deferred.
