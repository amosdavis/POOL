# ADR-0006 — The scope of the architecture description: one description, seven
# viewpoints, a conformance statement, and no framework

- **Status:** Accepted
- **Date:** 2026-12-08
- **Concerns:** C-09, C-13, C-14, C-18 (from ../stakeholders.md)
- **Deciders:** Drake Davis

## Context

`docs/architecture/` holds eleven work products: `architecture-description.md`,
`conformance.md`, `iso-references.md`, `stakeholders.md`, `viewpoints.md`,
`quality.md`, `traceability.md`, `overview.md`, `protocol-architecture.md`
(+ its HTML edition), `model.toml` and `decisions/`. `conformance.md` §2 scores
the element **rationale** — which 42010 enumerates under a clause number that
is not verifiable on this tree, and which 42020 8.4.8 h) states without one
(`../architecture-description.md` §1's note) — as **Partial**, and the reason
it gives is not about the five ADRs — it is about their absence:

> "What is missing is *rationale for the description itself*: no artifact
> records why this description has this scope, why these seven viewpoints and no
> more, or what would make a future maintainer choose differently. 42020 clause
> 0.7 credits the rationale as the basis 'for decision makers … considering a
> range of options'; POOL's rationale covers the options inside a decision and
> not the shape of the description."

Four facts in the tree make that a real gap rather than a stylistic one:

1. **The scope is asserted, never justified.**
   `docs/architecture/architecture-description.md` §1 fixes what
   the description covers — `pool.ko`, `pool.sys`, the macOS/BSD daemon, the
   four adoption tools, `common/`, the adapters, the CI — and lists four
   exclusions: the IETF draft, the packaging pipelines, the removed browser
   extension, and hardware selection. No file says why the draft is out while
   `protocol-architecture.md` describes it, or why packaging is in scope
   "except where a packaging path forces a layering decision".
2. **The count of viewpoints is a count, not a result.**
   `viewpoints.md` §2 has V-01…V-07 and §4 rule 1 says an eighth may be added
   only when a `C-nn` concern has no viewpoint answering it. That is a rule with
   no record of its own derivation: the file's closing line reports "22 concern
   pairings across seven viewpoints, and covers all eighteen concerns C-01…C-18
   at least once", but nothing says why the eighteen concerns are the right
   eighteen, or what a *ninth* viewpoint would have to be.
3. **The gates that keep the description true did not all exist when the shape
   was chosen.** `scripts/check-architecture.sh` and
   `scripts/check-model-consistency.sh` were in the tree; CR-3 was reviewed by
   hand (`traceability.md`, "Coverage rule", and gap **G-3** in
   `architecture-description.md` §8). Choosing "make the description's own
   consistency lintable" as a goal was therefore a choice taken before its
   cheapest half existed.
4. **42010's own text is not in this workspace.** `papers/42020/text/` holds
   133 clause files; there is no `papers/42010/text/`. `viewpoints.md` §1 says
   so, and `viewpoints.md` §1's second table marks *model kind*,
   *correspondence rule* and *rationale* with "clause number not verified".
   Whatever scope this ADR records was therefore chosen against 42020's text
   plus a *secondary account* of 42010 — which is the honest provenance of the
   seven-element structure `architecture-description.md` §3 uses.

## Decision

Four rules, in force from 2026-12-08.

1. **One description, scoped to the system, with a stated exclusion.**
   `architecture-description.md` is the architecture description in the sense of
   42020 3.5, verified against
   `papers/42020/text/017-3-5-architecture-description.md` — *"work product
   (3.26) used to express an architecture (3.3)"*, sourced
   `[ISO/IEC/IEEE 42010:2011, 3.3, modified]`. 42010's own `3.5` is a secondary
   account; the on-disk clause is 42020's.
   Its scope is POOL as a system, per its §1, and *every* exclusion it names
   must name the artefact that is out **and** the reason it is out. An
   exclusion with no reason is an omission.
2. **Seven viewpoints, and an eighth is owed by a concern, not by an idea.**
   `viewpoints.md` §2's V-01…V-07 stand. The rule that grows the catalogue is
   §4 rule 1: add a viewpoint only when a `C-nn` in `stakeholders.md` §2 has no
   viewpoint answering it, name that orphaned id in the new row, give the row
   all six catalogue columns, and state what the new viewpoint does *not* claim.
   A viewpoint added for a concern already framed is, in §4's own words, "a
   duplicate wearing a new name".
3. **The conformance statement is part of the description, and its rationale
   lives here.** `conformance.md` carries the verdicts per element and per
   activity; the reason for the *shape* behind those verdicts — one description
   rather than three, tailored conformance rather than a full 42020 claim, the
   ADR/AD pair as the unit of conformance — belongs in this file and not in a
   comment in `conformance.md`.
4. **Description-level consistency is enforced by a gate or by a named rule in
   `conformance.md` §5, never by attention.** A rule that must change together
   with another file is written down in §5's list; a rule that can be checked by
   a script is a script. "Someone will notice" is not a mechanism, and the drift
   linter sitting unwired in the tree (`spec/RUNTIME_INTEGRITY.md` §2.5, RT-X01)
   is the recorded instance of what happens when it is.

**A future maintainer chooses differently when any of these four fails:**

- **More than one maintainer, or an external reviewer with standing.** Rule 2
  stops being sufficient the moment a second party can raise a concern that
  `stakeholders.md` does not carry: 42020 9.4.3b wants relevant stakeholders and
  their concerns identified as part of evaluation, and today one person does the
  identifying. A stakeholder forum makes 42020 clause 6 real and the "governance
  is collapsed" departure in `conformance.md` §4 item 5 stops being a departure.
- **A second consumer of the description.** Every artefact here exists for one
  reader. A tool that parses `model.toml` into a graph, or an IETF reviewer who
  needs the wire model separately, wants a second *model kind* rather than a
  second description — that is gap **G-4**, and it is the cheapest way to be
  wrong about this scope.
- **The description stops being able to answer its own concerns.** When a
  `C-nn`'s "Where answered" cell points at a file that has moved, or a gate
  covers a claim nobody re-reads, the scope has outgrown the mechanism and
  rule 4 is the one to revisit.
- **The gates become the claim.** `scripts/check-*.sh` exist so a verdict in
  `conformance.md` is checkable. If a gate ever passes on a description nobody
  read, it has become the claim it was meant to test.

## Consequences

**Cheaper:**

- Adding a file under `docs/architecture/` now has a stated answer to "what is
  it": one of the seven element types of `architecture-description.md` §3, or a
  view registered in `viewpoints.md` §3. `architecture-description.md`'s
  artefact table — the unnumbered one under its title, which §1's note heads —
  is the index, and a file that fits neither row is a decision this ADR forces
  rather than a document to be written.
- The two Partial verdicts in `conformance.md` §2 that are about *shape* rather
  than *content* — the Rationale row this file closes part of, and the
  Correspondence-rules row whose CR-3 half is gap G-3 — can now be argued
  against a written reason. Before, the only defence was the files themselves.
- Reversing the scope is a decision with a name. Someone who wants three
  descriptions, or a framework, or an eighth viewpoint for an interesting idea
  now has a file to contradict instead of a habit to break.

**More expensive:**

- `conformance.md` §2's Rationale element stays **Partial**. This file supplies
  the shape; it does not supply an elicitation record, so "why these eighteen
  concerns" is still answered by the register's own §4 change log rather than by
  anything a reviewer could interview. Claiming Yes here would be the same
  failure as a gap table with no gaps.
- Rule 4 makes every new claim about the description a potential new gate, and
  gates cost CI minutes and maintenance. A gate that fails for a reason it
  cannot name is worse than none, which is why `check-architecture.sh`'s exit 2
  ("a gap it could not resolve") is not a pass.
- Three of this file's clause citations are inherited from a secondary account
  of 42010 rather than read from it — 5.3 and 7.4.6 for the seven element types,
  and 3.5 for the definition. The marking is honest and it is a permanent mark:
  a future editor who "fixes" it without opening `papers/42010/text/` has
  changed nothing.

**A future maintainer must now:**

- Index a new ADR in **both** `decisions/README.md`'s index table and
  `architecture-description.md` §5, in the same commit — the numbering rule in
  `decisions/README.md` already requires it, and an unindexed ADR is "a file with
  no number … [that] will not be found".
- Name the reason for a scope exclusion in the same sentence as the exclusion,
  in `architecture-description.md` §1.
- Refuse a viewpoint for a concern already framed, and name the orphaned `C-nn`
  when one is not.
- Add the new rule to `conformance.md` §5's "rules that must change together"
  list, or write the script that checks it.

## Alternatives rejected

- **The status quo: no conformance statement, and no rationale for the
  description.** This is what the tree held before this branch —
  `docs/architecture/overview.md` listed six related artefacts and named no ISO
  clause anywhere (recorded at ADR-0003's Context, item 1). Rejected because a
  description whose scope is unwritten is reversed by the next person to find it
  inconvenient, and because 42020 4.3 makes the *claim* the artefact: without a
  statement there is nothing to be conforming or non-conforming about.
- **Cite 42010 only in the IETF draft, and leave `docs/architecture/`
  descriptive.** Rejected on the object under test: the draft is a *protocol*
  specification, and `architecture-description.md` §1 deliberately scopes it out
  of the description while the views describe it. Conformance in the draft would
  make the draft's conformance POOL's conformance, and the draft has a version
  number (`ietf/draft-davis-pool-03.xml`) that moves for reasons unrelated to
  whether the documentation conforms.
- **A full 42020 six-process declaration — all six processes, conformance to
  outcomes.** Rejected because four of the six have no artefact: governance
  needs directives and a forum (6.4.1d–j), management needs a charter
  (7.4.1c) and effectiveness monitoring (7.4.5b), and `conformance.md` §3 scores
  both as "No — collapsed". 42020 4.3 Note 2 is what permits the cheaper claim —
  users "could have innovative process variants or life cycle models that
  achieve the objectives of the declared set of processes without implementing
  all of the activities or delivering all the work products" — and 4.4 is what
  requires a rationale for the tailoring, which is why this file exists rather
  than a comment in `conformance.md` §1.
- **Three descriptions, one per platform.** `linux/`, `windows/driver/` and
  `macos/` are three implementations of one protocol, and `stakeholders.md` §3
  (C-04) already records that they are "one protocol behind three adapters, not
  three implementations". Three descriptions would triple the correspondence
  rules to keep in sync for a distinction the tree does not make. The layering
  model carries the platform difference instead, and `model.toml`'s `[mapping]`
  is the single place a file's layer is declared.
- **An architecture framework as the top-level artefact** (TOGAF, ZEUS, GERAM —
  42020 Annex H). Rejected on scale: `iso-references.md` §2 records 42020 Annex
  D's own note that it "refines the Enterprise Reference Architecture of ISO
  15704", and POOL is not an enterprise. `conformance.md` §3's enablement row
  already concedes the consequence — 5.5's example of enabling capabilities
  includes "frameworks", and "POOL has viewpoints, templates and tools, and no
  framework".
- **Skip the ADR log and keep rationale in prose**, where it already is:
  `spec/RUNTIME_INTEGRITY.md` §3's eight tenets, `spec/SECURITY.md` §6.1 and
  `overview.md`. Rejected because those files state the *rule* and not the
  *choice*: they say "verify by behaviour", not what was rejected to get there.
  42020 8.4.8 g)/h) names "Capture architecture decisions" and "Capture key
  architectural concepts, properties of interest, rationales, conditions,
  constraints and assumptions in the specified form" — a specified form, and
  `decisions/README.md`'s template is that form. The prose stays authoritative
  for the rule; the ADRs record why it was chosen (the log's own 2026-12-08
  entry says exactly this).
- **One meta-description that scopes everything, including a per-artefact
  rationale section in each file.** Rejected because it puts the rationale in
  the file it explains, where the only reader is the person who wrote it. A
  rationale a reader meets while reading `viewpoints.md` is invisible at the
  moment they are deciding whether to add a viewpoint; it has to be one level
  up.

## ISO clause that makes this architectural

- **ISO/IEC/IEEE 42020:2019, 3.5 (architecture description)** — verified against
  `C:/Users/adavi068/papers/42020/text/017-3-5-architecture-description.md`:
  "work product (3.26) used to express an architecture (3.3)", sourced
  "[ISO/IEC/IEEE 42010:2011, 3.3, modified]". This is why the description is
  *one* work product with a scope, rather than a directory of documents.
- **ISO/IEC/IEEE 42020:2019, 4.3 (full conformance cases) and 4.4 (tailored
  conformance)** — verified against `036-4-conformance.md`. 4.3 names the three
  criteria (outcomes, activities, work products) and Note 2 the permission to
  omit activities and work products; 4.4 requires that a tailored claim "shall
  demonstrate achievement of the outcomes, activities and work products as
  tailored" and that "**a rationale shall be provided to show relevance of this
  tailoring**". That sentence is the clause this ADR satisfies.
- **ISO/IEC/IEEE 42020:2019, Annex A (normative Tailoring process), A.3.3
  f)–h)** — verified against
  `105-annex-a-normative-tailoring-process.md`: "Record the rationale for the
  tailoring in terms of the reason for tailoring, the architecture process
  impacted and the nature and extent of such impact"; "Provide explanation for
  why each life cycle process was tailored or why each outcome, activity or task
  was deleted"; "Provide sufficient information for future determination of the
  purpose and rationale for making these decisions." h) is the clause that makes
  the "a future maintainer chooses differently when" list above normative rather
  than editorial.
- **ISO/IEC/IEEE 42020:2019, 0.7 (benefits from use of this document)** —
  verified against `008-0-7-benefits-from-use-of-this-document.md`: rationale
  helps "decision makers and program/project managers … consider a range of
  options during creation and usage of architectures". This is the clause
  `conformance.md` §2's Rationale row cites, and the reason the record names
  seven rejected alternatives with the repo fact that rejects each.
- **ISO/IEC/IEEE 42020:2019, 8.4.8 b)/e)/g)/h)/l)** — verified against
  `075-8-4-8-capture-architecture-concepts-and-properties.md`: b) "Define the
  purpose, scope, breadth and depth for the necessary architecture views and
  models" is the scope decision; e) "Specify the form(s) of expression …
  suitable for their intended users" is the Markdown-plus-two-shell-gates
  choice; g)/h) are the ADR log; l) "Develop an architecture description
  consisting of relevant viewpoints, views, models, model correspondences" is
  the seven-element structure.
- **ISO/IEC/IEEE 42020:2019, 10.4.3 d)** — verified against
  `098-10-4-3-identify-or-develop-architecture-viewpoints.md`: "**Capture
  rationale for selection of framework(s), viewpoints, templates, metamodels and
  model kinds**." This is the clause the *seven viewpoints and no more* decision
  answers, and it is the reason decision 2 above is a rule rather than a
  preference.
- **ISO/IEC/IEEE 42020:2019, 9.4.8 c)/d)/g)** — verified against
  `089-9-4-8-characterize-architecture-s-based-on-assessment-results.md`:
  c) characterise tradeoffs "with respect to quality attributes, stakeholder
  concerns, architecture concepts and properties, costs, risks and
  opportunities"; d) assess whether "relevant mandates and imperatives,
  including relevant policies and standards, are met"; g) "determine, as
  appropriate, where the architecture(s) fail to meet objectives and satisfy
  stakeholder concerns". Together these three are why a scope decision is an
  architectural artefact and not a README paragraph.
- **ISO/IEC/IEEE 42020:2019, Annex F.1/F.2** — verified against
  `122-annex-f-informative-architecture-enablement-and-process-enabling-resources.md`.
  F.1's three key enablers — repository, library, registry — are 42020 3.19,
  3.10 and 3.18, verified against `031-3-19-repository.md` and
  `022-3-10-library.md`; `conformance.md` §4 item 3 records that POOL's three
  are one git tree. F.2's list of process-enabling resources is where
  "architecture viewpoints" and "work product templates" sit, which is what
  `viewpoints.md` and `decisions/README.md` are.
- **ISO/IEC/IEEE 42020:2019, 5.5 (Architecture Enablement process)** — verified
  against `041-5-5-architecture-enablement-process.md`, including its EXAMPLE
  note listing "procedures, methods, tools, frameworks, architecture viewpoints,
  work product templates, decision support systems, storage, configuration
  management and reference models". POOL performs enablement with a subset of
  that list; `conformance.md` §3 scores it Partial on that basis.
- **ISO/IEC/IEEE 42010:2022, clause 5.3 (the seven element types), 7.4.6 and
  3.5 — *clause number not verified against 42010's own text*.** There is no
  `papers/42010/text/` in this workspace, so the seven-element structure, the
  term *model kind* and the term *correspondence rule* are cited from
  `architecture-description.md` §3–§4 and from `viewpoints.md` §1, which marks
  both terms "clause number not verified". The structure is load-bearing in
  this description regardless of whether 42010's numbering is right; that is
  the same argument `conformance.md` §4 item 8 makes.

## Evidence

- `docs/architecture/conformance.md` §2, the **Rationale** row — "no artifact
  records why this description has this scope, why these seven viewpoints and no
  more, or what would make a future maintainer choose differently". This ADR is
  the answer to that row.
- `docs/architecture/conformance.md` §4 items 3, 5 and 6 — the repository/
  library/registry, the governance collapse and the SQuaRE-mapping departures,
  each of which a different scope decision would have resolved.
- `docs/architecture/architecture-description.md` §1 — the scope
  and the four exclusions, with no reasons attached.
- `docs/architecture/architecture-description.md` §3 (the seven element types)
  and §5 (the ADR index this file joins) — the structure the description is
  shaped by.
- `docs/architecture/viewpoints.md` §2 (V-01…V-07 with concerns, model kinds and
  anti-claims) and §4 rules 1–6 — the rule the count is governed by.
- `docs/architecture/stakeholders.md` §2 (C-01…C-18) and §3 — the concern
  register the viewpoint count covers, and C-04's "one protocol behind three
  adapters, not three implementations" which rejects the per-platform
  alternative.
- `docs/architecture/decisions/README.md` — the template, the numbering rule and
  the 2026-12-08 change-log entry that separates the tenets (the rule) from the
  ADRs (the why).
- `docs/architecture/traceability.md`, "Coverage rule" — CR-3 reviewed by hand,
  and `architecture-description.md` §8 gap **G-3**, the mechanism this ADR's
  decision 4 is about.
- `scripts/check-architecture.sh`, `scripts/check-model-consistency.sh` — the
  two gates that predate this decision; `spec/RUNTIME_INTEGRITY.md` §2.5
  (RT-X01) is the recorded case of a gate unwired.
- `C:/Users/adavi068/papers/42020/text/` — 133 clause files, including
  `017-3-5-architecture-description.md`, `036-4-conformance.md`,
  `008-0-7-benefits-from-use-of-this-document.md`,
  `075-8-4-8-capture-architecture-concepts-and-properties.md`,
  `089-9-4-8-characterize-architecture-s-based-on-assessment-results.md`,
  `098-10-4-3-identify-or-develop-architecture-viewpoints.md`,
  `105-annex-a-normative-tailoring-process.md`,
  `122-annex-f-informative-architecture-enablement-and-process-enabling-resources.md`,
  `031-3-19-repository.md`, `022-3-10-library.md`, `041-5-5-…` and `025-3-13-model.md`.
  No `papers/42010/text/` exists in this workspace, which is why three citations
  above are marked unverified.

## Related

- [ADR-0003](ADR-0003-iso-42010-conformance.md) — constrains the description to
  42010 and adopts the per-decision clause rule. This ADR sets the *scope* that
  ADR-0003's conformance claim is about; the two are compatible by design, and
  if they ever disagree, ADR-0003 owns the claim and this file owns the shape.
- [ADR-0001](ADR-0001-fixed-cipher-suite.md),
  [ADR-0002](ADR-0002-os-named-directories.md),
  [ADR-0004](ADR-0004-verify-by-behaviour.md),
  [ADR-0005](ADR-0005-dependency-inversion-ports.md) — the five decisions this
  file's decision 1 treats as the content of the description, as distinct from
  its shape.
- `docs/architecture/conformance.md` §1–§5 — the claim this ADR's rationale
  supports, and §5's rules that must change together.
- `docs/architecture/viewpoints.md` §4 — the adding-a-viewpoint rule.
- `docs/architecture/decisions/README.md` — the template, numbering and status
  vocabulary.
- `spec/RUNTIME_INTEGRITY.md` §3 (tenets T1–T8) and §2.5 (RT-X01) — the binding
  constraints and the unwired-gate case.
