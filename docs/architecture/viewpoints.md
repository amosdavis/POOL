# POOL Architecture Viewpoints

> Under ISO/IEC/IEEE 42010 a **viewpoint** is the set of conventions for the
> construction, interpretation and use of architecture **views** to address
> specific stakeholder **concerns**; a **view** is the architecture expressed
> from the perspective of specific stakeholders regarding specific aspects of
> the architecture entity and its environment. This file is POOL's *viewpoint
> catalogue*: it names the seven viewpoints every view in `docs/architecture/`
> is built under, and says for each one what it claims and — just as
> important — what it does not claim. The rule is strict: **every view in this
> repository is built under a viewpoint listed in §2, and no view is accepted
> without one.** A view whose viewpoint is unknown cannot be interpreted, so
> it is prose rather than an architecture view.

## 1. Terms of art

Clause numbers below are given against **ISO/IEC/IEEE 42020:2019**, because
that text is on disk here and every one of them was read. 42020's clause 3 is
the same vocabulary 42010 uses — 42020 §3.5 is sourced "[ISO/IEC/IEEE
42010:2011, 3.3, modified]" — so the definitions transfer, but the *numbers*
may not. Where a term's only home is 42010 itself, that is said, and no clause
number is invented for it.

| Term | Clause | Definition (paraphrase) |
|------|--------|-------------------------|
| architecture | 42020 3.3 | The fundamental concepts or properties of an entity in its environment, and the governing principles for the realisation and evolution of that entity and of its related life-cycle processes. |
| architecture collection | 42020 3.4 | A group of architectures held by an organization that is subject to the organization's governance and management as a whole. |
| architecture description | 42020 3.5 | A work product used to express an architecture. POOL's instance is `architecture-description.md`, which 42010 clause 3.5 also names as a "coincident collection" of models and views. |
| architecture entity | 42020 3.6 | The thing being considered, described, studied or otherwise addressed during the architecting effort. POOL's instance is POOL as a system (see `architecture-description.md` §1). |
| concern | 42020 3.8 | A matter of interest or importance to a stakeholder. |
| model | 42020 3.13 | An abstract representation of an entity that portrays, helps understand or predicts its properties. Note 2: a model can construct or express architecture views, and *should be governed by a model kind in accordance with 42010*. |
| stakeholder | 42020 3.21 | A role, position, individual or organization having a right, share, claim or other interest in an architecture entity or its architecture, reflecting their needs and expectations. |
| view | 42020 3.24 | An information item expressing the architecture from the perspective of specific stakeholders regarding specific aspects of the architecture entity and its environment. Note 1: a qualifier before "view" names the viewpoint it belongs to — operational view, services view. |
| viewpoint | 42020 3.25 | The conventions for the construction, interpretation and use of architecture views to address specific concerns about the architecture entity. Note 2: an architecture view **shall** be governed by its viewpoint. |
| work product | 42020 3.26 | An artifact associated with the execution of a process. |

Terms the catalogue also uses, and how far each is sourced:

| Term | Clause | Definition and sourcing |
|------|--------|-------------------------|
| model kind | **clause number not verified** | A *model kind* governs a model: the kind of entity it represents and the constraints and notation it must use. 42020 3.13 Note 2 sends the reader to 42010 for it, but 42020 clause 3 does not define it and 42010:2022's own numbering is not in this workspace. POOL's one model kind is the typed layer model, `schema = "pool.architecture.v1"` in `model.toml`; the absence of a second kind is gap **G-4**. |
| correspondence rule | **clause number not verified** | A statement of how elements of one model relate to elements of another. `architecture-description.md` §4 used to attribute the term to 42010 clause 5.3 and 7.4.6 — inherited, not re-verified — and now names the verified 42020 clauses instead (8.4.8 l)'s "model correspondences", 10.4.4 and 6.4.1 f); POOL's four instances (CR-1…CR-4) are declared there. |
| rationale | 42010 term of art | The account of *why* the architecture is as it is, including the options considered and rejected. 42020 0.7 supports the use without defining the term: decision makers are helped in "consider[ing] a range of options during creation and usage of architectures which are considered as a source of information and as a basis for the rationale when decisions are made". POOL's instance is `decisions/ADR-*.md`. |
| conformance | 42020 clause 4 | The claim that a work product satisfies a standard, with three full-conformance criteria (outcomes, activities, work products) and a tailored-conformance route requiring a rationale. POOL's instance is `conformance.md`. |
| evaluation | 42020 clause 9 | The process of determining the properties and characteristics of architectures against criteria, ending in findings and recommendations. POOL's instance is `architecture-description.md` §6. |
| architecture quality attribute | 42020 E.6.3 | The extent to which an architecture delivers value to its stakeholders, characterised by measures, factors and methods. POOL's instance is `quality.md` (V-06). |

Source files, all under `C:/Users/adavi068/papers/42020/text/`:
`015-3-3-architecture.md`, `016-3-4-architecture-collection.md`,
`017-3-5-architecture-description.md`, `018-3-6-architecture-entity.md`,
`020-3-8-concern.md`, `025-3-13-model.md`, `033-3-21-stakeholder.md`,
`035-3-23-task.md` (the file that carries both 3.24 *view* and 3.25
*viewpoint*), `036-4-conformance.md`, `004-0-3-purpose.md`,
`008-0-7-benefits-from-use-of-this-document.md`,
`098-10-4-3-identify-or-develop-architecture-viewpoints.md`,
`099-10-4-4-develop-models-and-views-of-the-architecture-s.md`,
`114-e-4-2-architecture-views.md`,
`119-e-6-3-architecture-quality-attributes.md`.

**Terms that could not be sourced here:** *model kind* and *correspondence
rule* have no verifiable clause number in this workspace, and *rationale* has
no clause number at all — only 42010's ownership of the term. All three are
marked in the table above rather than given a guessed number.

## 2. Viewpoint catalogue

Seven viewpoints. "Concerns framed" cites the `C-nn` ids in
`stakeholders.md` §2, "Stakeholders" the `S-nn` ids in `stakeholders.md` §1.
Under 42020 10.4.3 Note 2 the owner of a viewpoint should be whoever is most
familiar with the nature of the problem being resolved, so "Owner" is a
role, not a person.

| ID | Viewpoint | Concerns framed | Model kind | Language / notation | Owner |
|----|-----------|-----------------|------------|---------------------|-------|
| V-01 | Structural (layering) | C-09, C-11 | typed layer model (`pool.architecture.v1`) | TOML data plus a bash linter | Project maintainer |
| V-02 | Component (C1–C48) | C-02, C-03, C-07 | numbered element inventory | Markdown tables, one numbering prefix per diagram | Protocol designer |
| V-03 | Verification (tenet/failure mode → scenario) | C-05, C-06, C-12 | traceability matrix | Markdown tables over godog scenarios | Project maintainer |
| V-04 | Protocol / adoption | C-01, C-04, C-10 | wire-format model; migration-stage model | Normative prose and byte-layout diagrams | Protocol designer |
| V-05 | Runtime integrity / threat | C-08, C-15, C-16 | threat model: attack, impact, mitigation, gap | Markdown, one numbered failure mode per row | Security reviewer |
| V-06 | Quality (ISO/IEC 25010) | C-17, C-18 | quality model | Characteristic → measure → evidence table | Project maintainer |
| V-07 | Build & CI | C-09, C-13, C-14 | build-graph and gate model | YAML workflow files and `Makefile` targets | CI maintainer |

### V-01 — Structural view (layering)

1. **Concerns framed:** C-09 (does the dependency direction survive the
   directory layout?) and C-11 (can an outer layer quietly re-implement an
   inner one?). These are the concerns ADR-0002 and ADR-0005 answer.
2. **Stakeholders:** S-03 kernel/platform maintainer; S-10 downstream tool
   author; S-12 future maintainer of the decision log.
3. **Model kind:** one **typed layer** model, `schema = "pool.architecture.v1"`,
   in `docs/architecture/model.toml`. Five layers, outermost first:
   `interface > container > component > framework > frame`, each with a
   numeric rank under `[layers]`. A file maps to exactly one layer
   (`[mapping]`), a permitted inward edge is declared in `[edges]`, and the
   one exception — an inner rule exposed outward as a port — is declared in
   `[ports]`. **Machine-checkable: yes.**
   `scripts/check-architecture.sh` resolves every tracked `.c`/`.h` to a layer
   and every repo-local `#include "…"` to a target, and fails on an outward or
   layer-skipping edge that is not a port (exit 1) or on an include it could
   not resolve (exit 2, so an unchecked include cannot read as a pass).
   `scripts/check-model-consistency.sh` fails when the linter's hand-copied
   `RANK`, `MAPPING` or `PORTS` tables diverge from the model in either
   direction (CR-2). It reads `model.toml` with `sed` and parses nothing, so
   CR-4's "valid TOML" is a stated rule rather than an enforced one. Both run
   in `.github/workflows/kernel-build.yml` as the "Architecture layering
   check" and "Model consistency check" steps, and that workflow's `paths:`
   filter carries `docs/architecture/**` and `scripts/check-architecture.sh`,
   so an edit to the model alone re-runs the linter. The third gate,
   `scripts/check-traceability.sh` (CR-3), is wired the same way: a named
   "Traceability correspondence check" step and its script path plus
   `tests/features/**` in both `paths:` filters. It reads the two documents
   rather than the model, so its `paths:` entry is the one an edit to
   `traceability.md` or to a scenario title needs.
4. **Correspondence rules:** CR-1 (source tree ↔ typed model), CR-2 (typed
   model ↔ linter tables) and CR-4 (model ↔ valid TOML), all declared in
   `architecture-description.md` §4.
5. **How to construct a new view under this viewpoint:**
   - Add the path to `[mapping]` in `docs/architecture/model.toml` **and** the
     matching entry to `MAPPING` in `scripts/check-architecture.sh` in the
     same commit; a new port needs a `[ports]` entry and a `PORTS` entry too.
   - Add the cross-layer include and let the linter rule:
     `bash scripts/check-architecture.sh`. Use `VERBOSE=1` when an include is
     not being seen — the script writes `.scratch/all-includes.txt`.
   - Re-run the tie-breaker: `bash scripts/check-model-consistency.sh`.
   - If the decision is worth keeping, write
     `docs/architecture/decisions/ADR-nnnn-*.md` and index it in
     `architecture-description.md` §5.
6. **How to interpret it / what it does NOT claim:**
   - It does **not** claim the directories are layer-named. They are
     OS-named — `linux/`, `macos/`, `windows/`, `bridge/`, `shim/`, `relay/`,
     `vault/` — deliberately: `linux/Kbuild`, `debian/pool-dkms.dkms` and the
     platform service units encode those paths, and the model carries the
     layering instead. See "Why the directories are still OS-named" in
     `docs/architecture/overview.md`, and ADR-0002 for the formal version.
   - It does **not** claim a green run means clean design. The linter guards
     `#include` structure, not dynamic dispatch: function pointers wired up at
     runtime are outside it, which the gap under RT-X01 says in as many words
     (`spec/RUNTIME_INTEGRITY.md` §2.5).
   - It does **not** claim the five layer names are Clean Architecture's. The
     Dependency Rule is borrowed; the labels are POOL's, and a reader
     expecting `entity`/`usecase`/`interface`/`framework`/`drivers` will not
     find them.
   - It does **not** model behaviour. `common/pool_state.c` implements a state
     machine that no model kind in this repository covers (gap G-4), so a
     transition table is a claim, not a checked one.
   - It does **not** describe `tests/`. The linter defaults everything under
     `tests/`, and every unlisted `linux/*.c`, to `component`, and says so in
     its own header; that default is a convenience, not a modelled fact.

### V-02 — Component view (C1–C48)

1. **Concerns framed:** C-02 (which component owns which wire behaviour?),
   C-03 (what breaks if a component changes?), C-07 (where does a named
   guarantee live in code?).
2. **Stakeholders:** S-02 protocol designer; S-05 adopter running a legacy TCP
   app; S-10 downstream tool author.
3. **Model kind:** a **numbered element inventory** — one stable identifier
   per element, a legend beside each diagram, one row per element.
   **Machine-checkable: no.** Nothing lints `C17` against a symbol in the
   tree. What keeps it honest is the convention stated in
   `protocol-architecture.md` §2: each diagram owns one numbering prefix
   (`C#` components, `L#` layers, `F#` header fields, `H#` handshake steps,
   `D#` data-path steps, `T#` tenets, `RT-*` failure modes), and a number
   means the same thing wherever it appears.
4. **Correspondence rules:** **none yet** for the `C#` numbering. The view
   cross-references V-01's `L#` layer table and V-05's `T#`/`RT-*` tables, so
   those columns are constrained by CR-1 and CR-3 respectively, but no rule
   binds a `C#` id to source. `architecture-description.md` §9 rule 2 calls a
   view without a correspondence rule an unenforced claim; that warning
   applies here and is not hidden.
5. **How to construct a new view under this viewpoint:**
   - Give every new box an unused `C#` number and define it in the legend
     table beside its diagram, using the four columns Bands A–G already use:
     Component, Layer, Source, Responsibility.
   - Put the source path in the row, not in surrounding prose. A row without a
     path cannot be checked even by hand.
   - Name the `L#` layer so V-01 can be consulted, and the `RT-*` mode so V-03
     can be consulted.
   - Regenerate `docs/architecture/protocol-architecture.html` from the
     Markdown; the two files are the same view and must not diverge.
6. **How to interpret it / what it does NOT claim:**
   - It does **not** claim the `C#` series is exhaustive or gapless. Band A
     runs C1–C9, Band B starts at C11, and no row carries C10; a gap is not
     evidence of a missing component.
   - It does **not** claim every responsibility in a row is linted. Rows carry
     facts read out of the tree when the row was written; only the paths are
     checked, and by hand.
   - It does **not** claim to be the wire specification. `spec/PROTOCOL.md` is
     normative for the format; this view explains it.
   - It does **not** cover the browser extension (removed —
     `COMPLETION_PLAN.md`) or hardware selection, per the scope in
     `architecture-description.md` §1.
   - Its §11.3 family table still says `RT-K01…K09` have no BDD scenario,
     while `traceability.md`'s "Resolved" note records eleven `RT-K*`
     scenarios in `tests/features/failure_modes.feature` Category 8. Where the
     two disagree, **V-03 governs**: its model kind is the matrix, and the
     matrix sits closer to the feature files than this table does.

### V-03 — Verification view (tenet/failure mode → scenario)

1. **Concerns framed:** C-05 (is a tenet actually verified?) and C-06 (does a
   documented failure mode still have a test that names it?), plus C-12.
   ADR-0004 is this viewpoint's decision: verify behaviour, not binaries.
2. **Stakeholders:** S-01 node operator; S-04 security reviewer; S-07 CI
   maintainer; S-08 IETF reviewer.
3. **Model kind:** a **traceability matrix** — one row per tenet or failure
   mode, and a scenario column that must resolve to a real `Scenario:` line in
   `tests/features/*.feature`. **Machine-checkable: yes**, for the `RT-`
   half. `scripts/check-traceability.sh` checks that every back-ticked
   scenario title a row cites begins a real `Scenario:` line, that every
   `RT-` id a row cites is the id the row is labelled with, and that every
   `RT-` id `spec/RUNTIME_INTEGRITY.md` names appears in a row, and it prints
   the counts behind its verdict so a matcher that stops matching goes red
   rather than green. What it does **not** check is the expensive half: a
   tenet is not an `RT-` id, so the spec→matrix check reads no id from the
   `T1`–`T8` table, and a row may cite a real scenario that is the wrong one.
   That limit is written down in the "Coverage rule" at the foot of
   `traceability.md`, and it is gap **G-3**, closed in the narrower sense
   rather than assumed away.
4. **Correspondence rules:** CR-3 (tenet/failure mode ↔ verification
   scenario), in `architecture-description.md` §4: every tenet T1–T8 and
   every failure mode in the RT-C/S/A/U/X/K/T families appears in **exactly
   one** row, and that row names a scenario that exists.
5. **How to construct a new view under this viewpoint:**
   - Add the tenet or failure mode to `spec/RUNTIME_INTEGRITY.md` §2 with an
     id, and the scenario to the matching `tests/features/*.feature` file with
     a title that begins with that id, so the two are joinable by grep.
   - Add one row to the right table in `traceability.md` — Tenets →
     Scenarios, Failure Modes → Scenarios, or Implementation verification →
     Scenarios. CR-3 says exactly one, not at least one.
   - Run the suite, so the scenario is executed and not merely written. A
     scenario that greps a file is weaker than one that builds and runs a
     binary; `tests/unit/test_tko_verdict.c` is the example the "Resolved"
     note cites.
   - If a scenario cannot be written, say so in the row instead of leaving the
     cell blank.
6. **How to interpret it / what it does NOT claim:**
   - It does **not** claim coverage is linted *completely*. The
     scenario-existence check exists (`scripts/check-traceability.sh`, gap
     **G-3** closed), but it reads ids only from rows labelled `RT-`, and it
     never compares a row's failure mode with the steps under the scenario
     that row names.
   - It does **not** claim the scenarios are all behavioural. Several `RT-C*`
     scenarios analyse source text ("When the HMAC verification path is
     analysed"); T2 is the tenet that pushes the rest toward running binaries.
   - It does **not** claim the failure-mode ids are ratified. `RT-K01`–`RT-K09`
     are marked provisional in §2.6 of the spec pending a reviewer, while
     simultaneously no longer un-cited: `windows/driver/pool_km_wfp.c` cites
     RT-K02 and `tests/steps/phase1_steps.go` cites RT-K05. The coverage rule
     is about scenarios existing, not about the spec's provenance note.
   - It does **not** claim that a row means the threat is mitigated. It claims
     a *named scenario exists* for the mode; the spec's own "Gap" field per
     mode carries what is still open.
   - It does **not** cover the `P0-*`/`P1-*`/`P2-*`/`P3-*` implementation items
     as requirements. They have rows because they have scenarios, and their
     normative home is `COMPLETION_PLAN.md`.

### V-04 — Protocol / adoption view

1. **Concerns framed:** C-01 (which primitives are fixed, and what happens
   when one is missing?), C-04 (can a peer on another version interoperate?),
   C-10 (must an existing TCP application change?). ADR-0001 is this
   viewpoint's decision: fixed cipher suite, no negotiation, fail hard.
2. **Stakeholders:** S-02 protocol designer; S-05 adopter; S-06
   packager/distro maintainer; S-08 IETF reviewer; S-09 relay operator;
   S-11 (any stakeholder whose only interest is the wire, not the code).
3. **Model kind:** two models, **neither machine-checked**. A **wire-format
   model** — the 80-byte header layout, packet types, flags, error codes,
   handshake steps and the version matrix — as byte-layout diagrams and
   normative prose in `spec/PROTOCOL.md`. And a **migration-stage model** —
   three coexisting adoption phases — in `spec/MIGRATION.md`. Both are
   interpreted by reading; the format is exercised by tests, but nothing
   parses either file.
4. **Correspondence rules:** **none yet.** No rule binds a field name in
   `spec/PROTOCOL.md` to a struct field in `common/pool_proto.h` or
   `linux/pool.h`, nor a packet type to its encoder. That is the most likely
   next correspondence rule in the repository, and it is the same weakness
   V-02 carries.
5. **How to construct a new view under this viewpoint:**
   - State the wire consequence first and the implementation second — the
     order `spec/PROTOCOL.md` §2 and `protocol-architecture.md` §1 already use.
   - Give a new adoption path its own phase section in `spec/MIGRATION.md`,
     naming who deploys it and what they get immediately, the shape the three
     existing phases use.
   - State the version consequence explicitly: a new field or version means
     saying what a peer on the previous version does, which today is CLOSE with
     `POOL_ERR_VERSION_MISMATCH` (0x0A) at its first INIT.
   - Mirror the change into the IETF draft (`ietf/draft-davis-pool-0*.xml`),
     which §1 of the description excludes from scope but which this view
     describes.
6. **How to interpret it / what it does NOT claim:**
   - It does **not** claim the versions are interchangeable. `POOL_VERSION` is
     4 — the v2 identity/handshake plus mandatory receive credit — and
     `POOL_VERSION_PQC` is 3, that same handshake with an ML-KEM-768 key. A
     peer on any other version is refused before any puzzle work is spent.
   - It does **not** claim the fixed suite is universal. It is a v1 choice
     with a stated cost, and the cost is recorded in ADR-0001 rather than
     argued away.
   - It does **not** claim cross-version interoperability is an endpoint
     feature. Endpoints do not negotiate; the bridge terminates one version
     and initiates another.
   - It does **not** claim the adoption phases are equivalent. Phase 1 (the
     bridge) gives POOL's internal path while the application's bytes are
     plaintext at the edge, and RT-U02 records that re-encryption gap.
   - It does **not** claim `spec/SECURITY.md` is part of this view. That file
     is a vulnerability-response playbook — severity classes, timelines,
     disclosure — and belongs to V-05, not here.

### V-05 — Runtime-integrity / threat view

1. **Concerns framed:** C-08 (what is the threat model?), C-15 (what breaks
   it?), C-16 (is the detection mechanism itself trustworthy?).
2. **Stakeholders:** S-01 node operator; S-04 security reviewer; S-09 relay
   operator; S-08 IETF reviewer.
3. **Model kind:** a **threat model** in a fixed shape per mode — Component,
   Attack, Impact, Existing mitigation (partial or none), Gap — plus eight
   design tenets T1–T8, each with a Rationale, numbered implementation
   requirements and an "Addresses" list of the modes it covers.
   **Machine-checkable: no**, except through V-03, which is what turns a mode
   into an executable scenario: `scripts/check-traceability.sh` reads the
   `RT-` ids this view's threat model names and requires a matrix row for each.
   The tenets are not linted — they are keyed `T1`–`T8`, not `RT-` — so that
   half stays a review claim.
4. **Correspondence rules:** CR-3, read from the other end. The "Addresses"
   list of each tenet and the family sections of `spec/RUNTIME_INTEGRITY.md`
   §2 are the source side of the matrix in `traceability.md`; a mode added on
   one side without the other fails review.
5. **How to construct a new view under this viewpoint:**
   - Name the mode `RT-<family><nn>` and put it in the family section it
     belongs to — §2.1 crypto path, the session/audit/userspace families,
     §2.5 architecture drift, §2.6 the Windows kernel path, §2.7 the Linux
     takeover path.
   - Write all five fields, **including the Gap**. A mode with no gap is
     usually a mode nobody has looked at yet.
   - If the mode is about a property of the source tree rather than of
     running code, say so and cross-reference V-01 instead of restating the
     layering.
   - Add the row to V-03's matrix in the same change set; CR-3 is what makes
     the three edits one change rather than three.
6. **How to interpret it / what it does NOT claim:**
   - It does **not** claim mitigation. Most rows say "Existing mitigation
     (partial)", and those partial cases are the honest part of the model.
   - It does **not** claim a `Gap` is a defect. Some are documented limits
     whose mitigation *is* the documentation; RT-T03 says so directly — "a
     documented limit is not a detected one".
   - It does **not** claim the threat is only software. §1.1 covers live
     binary patching, hardware overlay circuitry, microcode and firmware
     modification, and memory-bus interception; §1.3 item 5 lets the attacker
     modify the detectors themselves, the *quis custodiet* problem.
   - It does **not** cover `spec/SECURITY.md`. That file is the
     vulnerability-response playbook (four severity classes, response
     timelines, coordinated disclosure, per-primitive crypto playbooks), and
     it answers a different concern from the same stakeholder.
   - It does **not** treat the tenets as aspirations. §3 of the spec makes
     them binding: no code change is accepted if it violates a tenet or
     creates a new path for a documented failure mode.

### V-06 — Quality view (ISO/IEC 25010)

1. **Concerns framed:** C-17 (is POOL good, in a sense that is not an
   adjective?) and C-18 (which quality claims are still true?).
2. **Stakeholders:** S-12 future maintainer of the decision log; S-06
   packager/distro maintainer; S-07 CI maintainer; S-01 node operator.
3. **Model kind:** a **quality model** — ISO/IEC 25010 product-quality
   characteristics as rows, each with a sub-characteristic, a POOL measure,
   the method that takes the measure, the evidence artefact, and the gap.
   **Machine-checkable in part:** the gates behind the measures run in CI
   (V-07), but the mapping from characteristic to measure is authored prose in
   `docs/architecture/quality.md`. The architecture-level counterpart is
   42020 E.6.3's *architecture quality attributes* — measures, factors and
   methods — which is the framing the tenets T1–T8 sit under.
4. **Correspondence rules:** **none yet.** Nothing binds a `quality.md` row to
   a scenario or a CI job, so a measure can still be cited after its gate has
   been removed. The cheap rule, if one is written, is that each row's
   "Evidence today" cell must name a workflow or scenario that still exists.
5. **How to construct a new view under this viewpoint:**
   - Take the characteristic and the sub-characteristic from ISO/IEC 25010.
     Do not invent a seventh characteristic to fit a result.
   - Name the measure as a number with a unit, then the method that produces
     it, then the artefact that records it. In that order.
   - Where no measure exists, write "unmeasured" rather than an adjective, and
     add the row to the gap list in `quality.md` §6.
   - Keep the gap numbering consistent with G-1…G-6 in
     `architecture-description.md` §8; new gaps start at G-7 and are numbered in
     `quality.md` §6, which currently runs to **G-18**. The two tables must
     never disagree, and `conformance.md` §4's D-7 shows why the bound matters:
     it names G-7 and G-8 beside G-6 so that "closed" does not understate the
     residue.
6. **How to interpret it / what it does NOT claim:**
   - It does **not** claim every 25010 characteristic is measured. The
     unmeasured ones are named with a reason, in `quality.md` §1.
   - It does **not** claim a benchmark is a target. The 500 MB run at
     24.3 Mbps between two QEMU VMs (`README.md`, Status) is a recorded
     result, and reading it as a service objective is a category error.
   - It does **not** claim the eight tenets are 25010 characteristics. They
     are architecture constraints; E.6.3 is the standard's framing for what
     they serve, not a mapping between the two lists.
   - It does **not** rank the characteristics. Trade-off analysis is E.6.3's
     business and POOL does not perform it.
   - It does **not** claim the SBOM or the pin sidecars are quality evidence
     by themselves: `scripts/generate-sbom.py` produces an artefact on demand
     and `scripts/stamp-pin.sh` writes `<binary>.sha256` files that C38 then
     verifies — the claim is about verification, not about the files existing.

### V-07 — Build & CI view

1. **Concerns framed:** C-09 (does the layering still hold in every build?),
   C-13 (does this still build on all three platforms?), C-14 (is every claim
   in the docs still backed by a run?).
2. **Stakeholders:** S-03 kernel/platform maintainer; S-06
   packager/distro maintainer; S-07 CI maintainer; S-01 node operator.
3. **Model kind:** a **build-graph and gate model** — one workflow per
   platform or concern, path filters deciding when each runs, and a named gate
   step per check. All three architecture gates now satisfy that rule,
   `scripts/check-traceability.sh` (CR-3) included; it is a `make trace`
   target *and* a named step, which is the shape the other two already had.
   The files are `.github/workflows/kernel-build.yml`,
   `tests.yml`, `behavioural-tests.yml`, `macos-build.yml`, `windows-build.yml`,
   `debian-package.yml` and `attestation.yml`, plus the `Makefile` and
   `Kbuild` targets they invoke. **Machine-checkable: yes**, in the strongest
   sense available here — the view *is* the thing that runs, and a failing
   gate fails the job.
4. **Correspondence rules:** CR-1, CR-2 and CR-3 are all reached through
   `kernel-build.yml`: it runs all three linters as named steps and carries
   `docs/architecture/**`, all three script paths and `tests/features/**` in
   both of its `paths:` filters, so an edit to the model, to the matrix or to a
   scenario title re-runs the gate that reads it. CR-3 is the one that needed
   the extra filter entry, because its data source is the feature files and not
   the model. **No rule binds a documentation claim to a workflow**, which is
   exactly the job `quality.md` takes on by hand.
5. **How to construct a new view under this viewpoint:**
   - Add a workflow for the platform or concern, and put every path the gate
     reads into its `paths:` filter — including the model and the linter when
     the gate consults them, or the filter will silently skip the job.
   - Give each gate a step `name:` that says what it checks, so a red run is
     self-explaining; the linter steps already do this.
   - Make a check that cannot run a *failure*, not a pass. The linter's exit 2
     on its own misconfiguration exists for that reason.
   - Record the outcome somewhere a diff shows it; `tests/.run.txt` is
     tracked for that purpose, per `architecture-description.md` §6.
6. **How to interpret it / what it does NOT claim:**
   - It does **not** claim a green run means the tree is correct. It claims
     the gates that exist passed. A check nobody wired up is invisible here,
     and the failure is not hypothetical: the linter's own header records that
     it sat in the tree with no job and no Makefile target until it was wired
     in, "which is how a drift it was supposed to catch survived". CR-3 was
     unwired the same way once — a `make trace` target and no CI step — and is
     now a step; the general warning stands because nothing in this view stops
     the fourth gate from arriving that way.
   - It does **not** claim parity across platforms in depth. `windows-build.yml`
     and `macos-build.yml` build and smoke-test; the Windows kernel-path
     failure modes (RT-K*) are verified by scenarios, not by all three
     toolchains.
   - It does **not** claim packaging shares the same gates. DKMS, MSI and
     launchd have their own workflows and are out of the description's scope
     except where a packaging path forces a layering decision (ADR-0002).
   - It does **not** claim the release artefacts are current. The SBOM is
     generated on demand and the `.sha256` sidecars are written post-link.

## 3. View register

Every view in the repository, the viewpoint that governs it, and when it last
changed. Dates are `git log -1 --format=%cs -- <path>`, read on 2026-12-08.

| View | File | Viewpoint | Model kind | Machine-checked? | Last change |
|------|------|-----------|------------|------------------|-------------|
| Structural overview | `docs/architecture/overview.md` | V-01 | typed layer model, in prose | Yes, via `model.toml` + the linter | 2026-12-06 |
| Typed architecture model | `docs/architecture/model.toml` | V-01 | `pool.architecture.v1` layer model | Yes — CR-1, CR-2, CR-4 | 2026-12-05 |
| Architecture drift linter | `scripts/check-architecture.sh` | V-01 | enforcement, not a view | Yes — exit 1 drift, exit 2 misconfiguration | 2026-12-07 |
| Model/linter tie-breaker | `scripts/check-model-consistency.sh` | V-01 | enforcement, not a view | Yes — exit 1 on divergence | 2026-12-07 |
| Component walkthrough, Markdown | `docs/architecture/protocol-architecture.md` | V-02 | numbered element inventory | No | 2026-12-06 |
| Component walkthrough, HTML edition | `docs/architecture/protocol-architecture.html` | V-02 | numbered element inventory | No | 2026-12-06 |
| Traceability matrix | `docs/architecture/traceability.md` | V-03 | tenet/failure-mode → scenario matrix | Yes — `scripts/check-traceability.sh` (CR-3; G-3 closed) | 2026-12-07 |
| Runtime integrity tenets and failure modes | `spec/RUNTIME_INTEGRITY.md` | V-05 | threat model; T1–T8 plus the RT families | Partly — the `RT-` half of CR-3 is linted by `scripts/check-traceability.sh`; the `T1`–`T8` half is not | 2026-12-06 |
| Vulnerability response playbook | `spec/SECURITY.md` | V-05 | severity classes and response timelines | No | 2026-12-06 |
| Protocol specification v1 | `spec/PROTOCOL.md` | V-04 | wire-format model | No | 2026-12-06 |
| Migration strategy | `spec/MIGRATION.md` | V-04 | three-phase adoption model | No | 2026-12-04 |
| Any-port takeover note | `docs/linux-any-port.md` | V-04 | documented limit, not a model | No | 2026-12-06 |
| Quality model | `docs/architecture/quality.md` | V-06 | 25010 characteristic → measure | Partly, through V-07 gates | added 2026-12-08 |
| Kernel build gates | `.github/workflows/kernel-build.yml` | V-07 | gate model | Yes | 2026-12-07 |
| Test gates | `.github/workflows/tests.yml`, `behavioural-tests.yml` | V-07 | gate model | Yes | 2026-12-07 |
| Platform build gates | `.github/workflows/macos-build.yml`, `windows-build.yml`, `debian-package.yml` | V-07 | gate model | Yes | 2026-12-05 and 2026-12-06 |
| Attestation gate | `.github/workflows/attestation.yml` | V-07 | gate model | Yes | 2026-12-05 |
| SBOM generator | `scripts/generate-sbom.py` | V-07 | on-demand artefact | No — run by hand | 2026-12-06 |

Two files are deliberately **not** in this register: `stakeholders.md` and
this one. They are the stakeholder and concern register and the viewpoint
catalogue — the elements a view is built *under*, not views. That is why
`architecture-description.md` §3 lists them as elements 1, 2 and 3 and puts
the views at element 4.

## 4. Adding a viewpoint

42020 10.4.3a says a viewpoint is selected, adapted or developed *based on
stakeholder concerns*, and its Note 2 advises generalising a viewpoint so it
can be reused, nominating it for standardised use where the development is
extensive. That is the discipline POOL adopts:

1. **A viewpoint is added only when a concern in `stakeholders.md` §2 has no
   viewpoint in §2 above that answers it.** Name the orphaned `C-nn` id in the
   new row. A viewpoint added for a concern already framed is a duplicate
   wearing a new name.
2. **Never add a viewpoint for a concern already framed.** C-09 is the concern
   already framed twice, by both V-01 and V-07; it does not get its own
   viewpoint, it gets another view under one of those two.
3. **Give the new row all six catalogue columns.** A viewpoint with no model
   kind cannot be constructed against, one with no notation cannot be
   interpreted, and one with no owner has nobody to answer questions about it.
4. **State what the new viewpoint does not claim,** as §2 does for each of
   V-01…V-07. The anti-claims are what stop a reader over-reading the view.
5. **Add a correspondence rule if one applies, or write "none yet" and open a
   gap.** Three of the seven above carry "none yet" — V-02's `C#` numbering,
   V-04's field names and V-06's evidence cells — and that is recorded rather
   than hidden.
6. **Then write the view,** and register it in §3 with its model kind, its
   machine-checkability and its date. A view missing from §3 is a view nobody
   governs.

The catalogue above frames **19** concern pairings across seven viewpoints —
V-01 and V-06 carry two each, V-02, V-03, V-04, V-05 and V-07 three each — and
covers all eighteen concerns `C-01`…`C-18` at least once, `C-09` being the only
one framed twice. That is the state §4 rule 1 requires before an eighth
viewpoint may be added: the next one is owed by a concern with no answer, not
by an interesting new idea.
