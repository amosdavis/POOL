# ADR-0003 — Constrain POOL to ISO/IEC/IEEE 42010, and say which clauses are verified

- **Status:** Accepted
- **Date:** 2026-12-08
- **Concerns:** C-01, C-02, C-03, C-04, C-08, C-10 (from ../stakeholders.md)
- **Deciders:** Drake Davis

## Context

`docs/architecture/architecture-description.md` describes POOL against
ISO/IEC/IEEE 42010:2022 and, when this series was written, opened by conceding
the gap. The description then read: “This document is a conforming description
of the POOL architecture, but **not yet fully conforming** — clause 6
(stakeholders and concerns), clause 7 (views and viewpoints) and clause 8
(correspondence) are complete; clauses 5.3 (model kinds), 5.5 (viewpoints for
conformance) and the Annex A/B/D mappings are **stated but not yet evidenced**
against repository artefacts.” **That sentence is a quotation of the
description as it stood before this branch, not of it now:** the tree at HEAD
carries neither half of it — `grep -n "not yet fully conforming"
docs/architecture/architecture-description.md` returns nothing — and the AD
has since replaced the concession with an evidence table (§3) and a per-clause
mapping. It is reproduced here because it is the forcing function this ADR
answers, and it is kept verbatim rather than paraphrased so the concession
stays attributable to the text that made it.

**42020's** papers are on disk, and they are **not the ones this ADR's clause
numbers come from.** `papers/42020/text/` — the absolute user path
`C:/Users/adavi068/papers/42020/text/`, outside the repository; there is no
`papers/` directory inside it — holds **133** clause files, among them
`076-8-4-9-relate-the-architecture-to-other-architectures-and-to-releva.md`,
`073-8-4-6-characterize-solutions-and-the-tradespace.md`,
`098-10-4-3-identify-or-develop-architecture-viewpoints.md`,
`099-10-4-4-develop-models-and-views-of-the-architecture-s.md`,
`042-5-6-relationship-of-architecture-to-design.md`,
`111-e-2-architecture-concepts.md` and
`122-annex-f-informative-architecture-enablement-and-process-enabling-resources.md`.
`papers/42010/text/` **does not exist** on any tree — 42010 has never been
textified — so the 42010 clause *numbers* are carried from a secondary account:
42020:2019's own definitions, whose `017-3-5-architecture-description.md`
carries `SOURCE: ISO/IEC/IEEE 42010:2011, 3.3` and is the only file on disk in
which a 42010 clause number is quoted at all. That is the provenance
`architecture-description.md` §1 records for its own headings, and
`iso-references.md` §5 records as an open question (on-disk evidence points to
42010:**2011**, not 42010:2022).

**The edition year is the same case and gets the same treatment.** Every
`42010:2022` in this directory — including the one this ADR's own Decision
adopts — is carried from the same secondary account. 42020's Bibliography entry
[29] titles 42010 *Systems and software engineering — Architecture description*
and gives it **no year**; 42020's own 3.5 sources the term to `42010:2011, 3.3`.
Reading the bracket as proof that the current edition is 2011 would be reading
more into it than it carries: it proves which edition 42020:2019 borrowed its
definition from. So the year stays `2022`, is not silently rewritten to 2011,
and is marked wherever it is load-bearing. `iso-references.md` §5's bullet on
the year states the same policy — the citations "are left as they are, with this
note as the pointer, rather than silently rewritten" — and this ADR's rule 1 is
the rule that makes it a rule rather than a preference.

Every 42010 clause number below is marked with that provenance rather than with
a file it was not read from.

Three facts in the tree bear on how far the claim should go:

1. `docs/architecture/overview.md`'s “References” list named **six** related
   artefacts and no ISO clause anywhere — at the time this ADR was written the
   heading was at `:88` and the list at `:90-97`, in a 97-line file, which is
   what this fact is about. The line numbers have since moved and the count has
   since changed; the *claim* — no ISO clause in that list — has not.
2. `docs/architecture/stakeholders.md` exists with `S-01`…`S-12` and `C-01`…`C-18`
   and was *not* in that list. It is now; fact 2 was the reason the list was
   corrected rather than left as a record of what a reader would find.
3. `docs/architecture/model.toml` announced a directory-to-layer scheme and
   then did not implement one. The `[mapping]` section's own comment, at
   `model.toml:29`, reads “Directory -> layer mapping. Paths are
   repo-relative.”, and every key under it is a *file* path —
   `"common/pool_state.h"` at `:32`, `"linux/pool_main.c"` at `:52` — not a
   directory. The comment therefore names a scheme the block does not implement,
   which is the sort of claim a linter that reads line-wise cannot contradict.
   *(The block's duplicate keys and its pasted-twice comment block are gone;
   the misleading comment is not. That is the split `quality.md` §6 records as
   **G-1**'s half-closed state, and it is why this fact is kept rather than
   deleted: the departure it recorded — a second source of truth going
   unchallenged — is what this ADR answers.)*

## Decision

Constrain POOL's architecture description to ISO/IEC/IEEE 42010 — the
edition this tree cites as `42010:2022`, a year carried from a secondary account
and marked rather than evidenced (§Context) — and adopt these four rules for how
the conformance is *stated*:

- **Every clause claim names the clause and the file it was read from.** A
  clause whose number came from a secondary source (`architecture-description.md`
  §3/§4, `.github/copilot-instructions.md`) is marked *not independently
  verified* rather than silently asserted.
- **The same applies to the edition year.** A standard cited with a year no file
  on this machine carries is cited with that year **and** the mark. The mark is
  written once, in `architecture-description.md` §1's note, and every file that
  cites `42010:2022` points at it rather than restating it; the citations are
  not rewritten to `42010:2011`, because the only on-disk evidence for 2011 is
  42020's source bracket and it does not say a 2022 edition is absent.
- **`architecture-description.md` carries the 42010 mapping; the ADRs carry the
  per-decision clause.** Each ADR has a mandatory
  "ISO clause that makes this architectural" section; the AD/ADR pair is the
  unit of conformance, not the ADs alone.
- **A stated-but-unevidenced clause stays stated-but-unevidenced** until a
  repository artefact is cited against it. Conformance is claimed per clause,
  never per standard.

Concretely, for the ADR series. Every 42010 number here is *clause number from
a secondary account; not verifiable on this tree*, per rule 1 — 42010's text is
not on disk, so none of them was read from the standard. Each names the verified
42020 clause that carries the same claim wherever one exists, which is the
second half of what rule 1 asks for:

- 42010 **5.4** (stakeholders and concerns) → `docs/architecture/stakeholders.md`.
  Verified carrier: **42020 8.4.3 f)**, *"Identify stakeholders and their
  concerns corresponding to each of these problems and opportunities"*, and
  8.4.8 d).
- 42010 **5.5** (views and viewpoints) → `docs/architecture/overview.md`
  (viewpoint: layering), `protocol-architecture.md` (viewpoint: protocol
  components C1–C48), `traceability.md` (viewpoint: tenet → scenario).
  Verified carrier: **42020 10.4.3**, *"Identify or develop architecture
  viewpoints"*, and 10.4.4, *"Develop models and views of the architecture(s)"*.
- 42010 **5.6** (relationships between views) → `docs/architecture/overview.md`
  §"Where the protocol lives (intent-first map)". Verified carrier: **42020
  8.4.8 l)**, whose "model correspondences" and NOTE 3 point at 42010 for the
  concept.
- 42010 **5.10** (conformance) → this series' Status vocabulary and the
  `docs/architecture/decisions/README.md` index. Verified carrier: **42020
  clause 4** (Conformance — 4.2 approach, 4.3 full-conformance cases, 4.4
  tailored), `papers/42020/text/036-4-conformance.md`.
- 42020 **8.4.6** (characterise solutions and the tradespace) → the
  "Alternatives rejected" section of every ADR.
- 42020 **8.4.9** (relate the architecture to other architectures) →
  ADR-0001's and ADR-0002's use of the build system and of the 42010/42020
  texts as constraining entities.
- 42020 **8.4.8 g)/h)** (architecture decisions and their rationale) → the
  ADR format itself.

## Consequences

**Cheaper:**

- The conformance claim is auditable by someone who has not read the standard.
  "Verified against `papers/42020/text/073-8-4-6-characterize-solutions-and-the-tradespace.md`"
  is a checkable statement; "this is Clean Architecture" is not.
- The per-ADR clause section doubles as the reason a decision is *architectural*
  rather than a preference. It is the difference between ADR-0001 recording
  "we chose X25519" and recording why no design trade was available at that
  point.
- `docs/architecture/stakeholders.md` gets a consumer. Before this series, the file existed
  and nothing cited it; every ADR now has a `Concerns:` header line pointing at
  its `C-*` identifiers.

**More expensive:**

- Every ADR is longer. The clause section is roughly a fifth of each file and
  is the part a reader skims.
- Some clause numbers are unverified. Marking them is honest but leaves the
  reader with a known gap, and it invites a future editor to "fix" the marking
  without actually opening the 42010 text.
- The per-decision clause citation duplicates the mapping in
  `architecture-description.md`. Two places to update when 42010 is re-read.

**A future maintainer must now:**

- Add an "ISO clause that makes this architectural" section to every new ADR,
  citing a file under `papers/42020/text/` — not a remembered clause number.
  Where the clause is a 42010 clause the number cannot be read from disk, cite the
  42020 clause the number was carried from, or say *clause number from a secondary
  account*.
- Cite `42010:2022` with the year and let `architecture-description.md` §1's
  note carry the mark; do not "correct" it to 2011 on the strength of 42020's
  source bracket alone, and do not add a new year without a file that carries it.
- Keep the `Concerns:` header line pointing at real `C-*` identifiers in
  `docs/architecture/stakeholders.md`.
- Not upgrade a *not independently verified* marking without opening the file.

## Alternatives rejected

- **Cite the standards loosely, in prose.** The status quo:
  `architecture-description.md` cites clauses in prose and `overview.md` cites
  none. Rejected because the concession sentence — "stated but not yet
  evidenced" — is the only thing making the gap visible, and a gap that is only
  visible in one file's prose gets fixed in that file.
- **One conformance matrix, no per-decision clauses.** Rejected because
  42020 8.4.8 g)/h) makes the *decision and its rationale* the artefact, not a
  matrix of decisions. A matrix row "8.4.6 — done" says nothing about which
  trade was characterised. `papers/42020/text/073-8-4-6-characterize-solutions-and-the-tradespace.md`
  is the clause text and it is about individual solutions.
- **Upgrade every clause claim to "verified" by re-reading the standards now.**
  Rejected on availability, not effort: there is no 42010 text on disk at all —
  `papers/42010/text/` does not exist — so the clause *numbers* then used in
  `architecture-description.md` §3/§4 (5.3 model kinds, 5.5 conformance
  viewpoints) were carried from that document's own account of 42020, and the
  honest state was "marked unverified". Both headings have since been
  re-pointed at verified 42020 clauses (8.4.8 l) with 10.4.3 and 10.4.4 for
  the element types, and 10.4.4 with 6.4.1 f) for the correspondence rules)
  and keep the unverified mark on 42010's own numbering. Two ADRs cite 42010
  5.3 on that basis
  (ADR-0001, ADR-0002) and say so. *(Since then both have been re-pointed at
  verified 42020 clauses — 8.4.8 h) for ADR-0001's rationale and 8.4.8 f) 1)
  for ADR-0002's model kind — and keep the mark, because the re-pointing is a
  better citation and not a verification.)*
- **Drop 42020 and cite only 42010.** Rejected because 42020 supplies the
  clauses the ADR series most needs: 8.4.6 (tradespace), 8.4.8 g)/h)
  (decisions), 8.4.9 (relation to other architectures). 42010 describes the
  architecture; 42020 describes the *process* that produced it, and an ADR is a
  process artefact.
- **Leave the ADRs clause-free and let `architecture-description.md` own all
  conformance.** Rejected because the file that owns conformance is the file
  that concedes it is incomplete, and because a decision recorded without a
  clause is a decision a later maintainer can reverse without contradicting
  anything.

## ISO clause that makes this architectural

- **ISO/IEC/IEEE 42010:2022, clause 5.10 (conformance)** — *clause number from a
  secondary account; not verifiable on this tree.* The number is carried from 42010's
  clause 5, which `iso-references.md` §5 records as unsourced on disk. The nearest
  clause actually on disk is 42020:2019 clause 4 (“Conformance” — full versus
  tailored conformance, `papers/42020/text/036-4-conformance.md`), and it is 42020's
  claim that this ADR's per-clause statement mirrors. The decision to claim conformance
  per clause, with an evidence citation each, is what that clause governs.
- **ISO/IEC/IEEE 42010:2022, 5.4 (stakeholders and concerns)** — *clause number from
  a secondary account; not verifiable on this tree.* Read against 42020:2019 3.8
  (“concern”, `papers/42020/text/020-3-8-concern.md`) and 3.21 (“stakeholder”,
  `papers/42020/text/033-3-21-stakeholder.md`), which are on disk. This is why every
  ADR carries a `Concerns:` line naming `C-*` identifiers.
- **ISO/IEC/IEEE 42010:2022, 5.5 (architecture descriptions; viewpoints)** —
  *clause number from a secondary account; not verifiable on this tree.* The claim it
  carries is 42020's, and it is verified: 10.4.3 (“Identify or develop architecture
  viewpoints”, `papers/42020/text/098-10-4-3-identify-or-develop-architecture-viewpoints.md`)
  and 10.4.4 (“Develop models and views of the architecture(s)”,
  `papers/42020/text/099-10-4-4-develop-models-and-views-of-the-architecture-s.md`).
  This is also why `architecture-description.md` §3's heading names those two
  clauses rather than 42010 5.5. Each named viewpoint above owns one file; that ownership is
  the ADR series’ contribution to the "stated but not yet evidenced" clause.
- **ISO/IEC/IEEE 42010:2022, 5.22-23 (architecture views)** — *clause number from a
  secondary account; not verifiable on this tree.* 42020:2019's Note 2 to entry on 3.23
  (“task”, `papers/42020/text/035-3-23-task.md`) states the corresponding rule —
  *an architecture view shall be governed by its viewpoint* — and Annex E.4.2
  (`papers/42020/text/114-e-4-2-architecture-views.md`) describes the conformant 42010
  description's view. Both are on disk; the 42010 number is not.
- **ISO/IEC/IEEE 42020:2019, 8.4.6 (characterize solutions and the tradespace)**
  — verified against
  `papers/42020/text/073-8-4-6-characterize-solutions-and-the-tradespace.md`,
  sub-clauses e) and f). This is the clause the "Alternatives rejected" section
  satisfies, and it is why each rejected alternative carries the reason rather
  than the name.
- **ISO/IEC/IEEE 42020:2019, 8.4.9 d)/e)** — verified against
  `papers/42020/text/076-8-4-9-relate-the-architecture-to-other-architectures-and-to-releva.md`.
- **ISO/IEC/IEEE 42020:2019, Annex E.2.1 (architecture as constraint)** —
  verified against `papers/42020/text/111-e-2-architecture-concepts.md`. The
  standards themselves are a constraining entity for this repository.
- **ISO/IEC/IEEE 42020:2019, Annex F.2 (process enabling resources)** —
  verified against
  `papers/42020/text/122-annex-f-informative-architecture-enablement-and-process-enabling-resources.md`.
  The ADR format and its clause section are an enabling resource, not a
  document convention.

## Evidence

- `docs/architecture/architecture-description.md` — the opening concession, as it
  stood **before this branch**: "not yet fully conforming … stated but not yet
  evidenced against repository artefacts." At HEAD the file carries no such
  sentence; §1’s provenance note and §3’s evidence table are what replaced it.
- `papers/42010/text/` — **absent.** The six 42010 clause files this ADR used to
  list here (`000-clause-4-architecture-description.md`,
  `014-5-5-architecture-descriptions.md`, `022-clause-5-conformance.md`,
  `024-5-22-23-2-4-23-3-5-architecture-views.md`, `026-5-3-architecture-viewpoints.md`,
  `032-clause-6-architecture-framework.md`) are on no tree; the entry is kept, marked
  absent, so the next reader does not go looking for them.
- `papers/42020/text/073-8-4-6-characterize-solutions-and-the-tradespace.md`,
  `076-8-4-9-relate-the-architecture-to-other-architectures-and-to-releva.md`,
  `042-5-6-relationship-of-architecture-to-design.md`,
  `111-e-2-architecture-concepts.md`,
  `122-annex-f-informative-architecture-enablement-and-process-enabling-resources.md`
  — the 42020 clause texts.
- `docs/architecture/overview.md` — the References list, which named no ISO
  clause and omitted `docs/architecture/stakeholders.md` and
  `conformance.md`. Both are named now; the list no longer omits the register
  this ADR exists to give a consumer, and it still names no clause, which is
  what Context fact 1 was about.
- `docs/architecture/model.toml:29-81` — "Directory -> layer mapping" over a
  block that maps files; the departure this series records.
- `docs/architecture/stakeholders.md` — `S-01`…`S-12`, `C-01`…`C-18`.
- `docs/architecture/traceability.md` — the tenet/failure-mode → scenario map
  that the 42010 5.5 viewpoint claim rests on.
- `docs/architecture/decisions/README.md` — the status vocabulary and template
  this ADR's conformance claim depends on.

## Related

- [ADR-0001](ADR-0001-fixed-cipher-suite.md),
  [ADR-0002](ADR-0002-os-named-directories.md),
  [ADR-0004](ADR-0004-verify-by-behaviour.md),
  [ADR-0005](ADR-0005-dependency-inversion-ports.md) — the decisions whose
  clause sections this ADR's rules govern.
- `docs/architecture/architecture-description.md` — the conformance mapping.
- `docs/architecture/stakeholders.md` — the concerns every ADR's `Concerns:` line cites.
- `docs/architecture/decisions/README.md` — the template and status vocabulary.
