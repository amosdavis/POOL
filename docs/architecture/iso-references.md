# ISO References

## 1. Normative

A reference is normative here when removing it would invalidate a claim in
this repository — a constant, a self-test vector, a size, a state machine or
a gate. These are the references the code is written against.

| Standard | Edition/year | Title | Used for | Where cited |
|----------|--------------|-------|----------|-------------|
| ISO/IEC/IEEE 42010 | 2022 as the tree cites it; on-disk evidence points to 2011 (§5) | *Systems and software engineering — Architecture description* — the title 42020's Bibliography `[29]` gives, undated (`papers/42020/text/130-bibliography.md`) | The terms of art the whole `docs/architecture/` tree is written in: architecture description, stakeholder, concern, viewpoint, view, model kind, correspondence, rationale. The seven element types `architecture-description.md` §3 follows are attributed to clause 5.3 — **clause number not independently verified**: 42010's own text is not in the store, and the only 42010 clause numbers quoted on disk are 3.1 and 3.3 (§5). | `docs/architecture/architecture-description.md:3` (its **Standard** line) and `:116` (§2's table row), cited by section elsewhere because that file grows: §1's clause-number note (`:57-101`), §3 (`:128`), §4 (`:156`), §5 (`:219`) and §7 (`:259`); `docs/architecture/viewpoints.md:1-11`; `docs/architecture/conformance.md` §1-2 |
| ISO/IEC/IEEE 42020 | 2019 | *Software, systems and enterprise — Architecture processes* — the running title on the store's copy (`009-0-8-limitations.md:21-22`); this repo also calls it *Architecture description process reference model*, a subtitle no clause file carries (blockquote below) | The process reference model. Clauses 6–11 name the six processes `conformance.md` §3 scores POOL against; clause 4.2/4.4 supply the full-vs-tailored conformance claim POOL makes; clause 3 supplies the definitions; Annex E.6.3/E.6.5 supply the quality framing; Annex F the enablers. | `docs/architecture/architecture-description.md:8` (its **Companion process standard** line) and `:117` (§2's table row), plus §1's re-point note (`:75-91`), which names 42020 8.4.8 b)/g)/h)/l), 6.4.1 f), 8.4.3 f), 9.4.3 b), 9.4.7 i) and clause 9 clause by clause; §8's heading (`:285`) and gap table (`:290-297`); `docs/architecture/viewpoints.md:12-46`; `docs/architecture/conformance.md` §3-4 |
| ISO/IEC/IEEE 42030 | 2019 | *Enterprise, systems and software — Architecture evaluation framework* | The evaluation approach: evaluator, criteria, method, frequency, result record. | `docs/architecture/architecture-description.md:118` (§2's table row) and §6 (`:240-257`), the evaluation approach itself; §8's **G-6** row (`:297`) cites 42030 5.3, and `:97` records that number as unverified |
| ISO/IEC 25010 | 2023 | *Systems and software engineering — Systems and software Quality Requirements and Evaluation (SQuaRE) — Product quality model* | The product quality model: characteristics and sub-characteristics mapped to POOL measures. Clause 8.4.4g Note 1 of 42020 names it as the generic model that may inform a project's own quality model, which is the licence for using it. | `docs/architecture/architecture-description.md:37` (the `quality.md` artifact row) and `:121` (§2's table row); `docs/architecture/viewpoints.md` V-06; `docs/architecture/quality.md` |
| FIPS 203 | 2024 (Aug), rev. with FIPS 203/204/205 | *Module-Lattice-Based Key-Encapsulation Mechanism Standard* | ML-KEM-768, the post-quantum half of the v3 hybrid handshake. Cited by **table, section and clause**, not by name: Table 2 for the sizes, §7.1 KeyGen (64 random `coins` bytes), §7.2 Encaps (32), §7.3 Decaps (0, and Decaps total — a ciphertext that does not re-encrypt must fail). | `linux/pool_mlkem.h:2,7,20,80,142,165,175,186`; `linux/pool_mlkem.c` (via `linux/pool_internal.h:27`); `linux/pool_mlkem.h` sizes in `model.toml:66-72`; `spec/SECURITY.md:440,495`; `README.md:11,280`; `COMPLETION_PLAN.md:175,216`; `windows/driver/pool_km_crypto.c:80,131`; `docs/architecture/protocol-architecture.md:186` |
| RFC 7748 | 2016 | *Elliptic Curves for Security* | X25519 — the fixed key-agreement function, and its §6.1 test vector, which is the known-answer test the module and the driver run at load. | `linux/pool_crypto.c` (X25519 KPP); `.github/workflows/attestation.yml:68` ("Verify X25519 BN (RFC 7748 §6.1)"); `spec/BEHAVIORAL_NUMBERS.md:139` ("§4.4 X25519 — RFC 7748 §6.1"); `tools/pool_behavioral_number/main.go:91`; `windows/driver/pool_km_crypto.c:12,471,514,521`; `windows/pool_win_platform.c:376`; `ietf/draft-davis-pool-03.txt:1340,1362` |
| RFC 8439 | 2018 | *ChaCha20 and Poly1305 for IETF Protocols* | ChaCha20-Poly1305, the fixed AEAD. Its §2.8.2 vector is the self-test the driver runs, and the AEAD round-trip check in the module is the same vector exercised in-kernel. | `windows/driver/pool_km_crypto.c:13,593` ("the RFC 8439 section 2.8.2"); `windows/README.md:224`; `ietf/draft-davis-pool-03.txt:1378`; `linux/pool_crypto.c` (AEAD self-test) |
| RFC 5869 | 2015 | *HMAC-based Key Derivation Function (HKDF)* | HKDF-SHA256 key derivation, and its two hard limits: the **255 × HashLen output ceiling** (enforced, with failure mode RT-C05) and the default salt being HashLen zero bytes. Test Case 1 is the attestation vector. | `linux/pool_crypto.c:882,899,973`; `.github/workflows/attestation.yml:61` ("RFC 5869 TC1"); `spec/BEHAVIORAL_NUMBERS.md:123` ("§4.3 HKDF-SHA256 — RFC 5869 Test Case 1"); `windows/driver/pool_km_crypto.c:12,582`; `ietf/draft-davis-pool-03.txt:1357` |
| RFC 8032 | 2017 | *EdDSA for Elliptic Curves* | Ed25519, the one signature scheme in the tree, used for v2 node identity. §7.1 test 1 is the self-test vector; a wrong answer refuses the module. | `linux/pool_crypto.c:112`; `windows/driver/pool_km_crypto.c:12,427,459`; `windows/README.md:224`; `tests/unit/test_v2_identity.c`; `tests/vectors/gen-hs2-vectors.mjs` |
| RFC 4231 | 2016 | *Authenticated Encryption with HMAC-SHA-256 … Test Cases* (HMAC-SHA-256) | HMAC-SHA256, the fixed packet-authentication MAC. Test Case 2 ("Jefe" / "what do ya want for nothing?") is the vector the module and the driver both check. | `linux/pool_crypto.c:61,439,492`; `windows/driver/pool_km_crypto.c:12,372,389`; `.github/workflows/attestation.yml:47` ("RFC 4231 TC2"); `spec/BEHAVIORAL_NUMBERS.md:90` ("§4.1 HMAC-SHA256 — RFC 4231 Test Case 2"); `COMPLETION_PLAN.md:165` |
| RFC 7539 | 2016 | *ChaCha20 and Poly1305 for IETF Protocols* (the earlier edition, superseded by RFC 8439) | The §2.8.2 AEAD vector as POOL's spec states it. Named in `spec/BEHAVIORAL_NUMBERS.md` where RFC 8439 names the same vector in the code — a live inconsistency worth closing (see §5). | `spec/BEHAVIORAL_NUMBERS.md:103` ("§4.2 ChaCha20-Poly1305 — RFC 7539 §2.8.2") |
| FIPS 180-2 | 2002 | *Secure Hash Standard* | SHA-256, the hash under everything: the journal chain, the HKDF, the behavioural numbers, the `.text` checksum. | `windows/driver/pool_km_crypto.c:13,543` ("FIPS 180-2 SHA-256("abc")") |
| POSIX | — (The Open Group base specifications) | *Porting and Communications* family | The socket and file semantics the shim intercepts and the platform layer assumes: `socket`, `connect`, `send`, `recv`, `readlink`, and the `_POSIX_C_SOURCE` feature-test macro that decides whether `<unistd.h>` declares `readlink()` at all. | `common/pool_integrity.h:67,71`; `README.md:205`; `spec/MIGRATION.md:52`; `ietf/draft-davis-pool-03.txt:893` |
| IETF draft `draft-davis-pool` | -03, 4 July 2026 (Experimental) | *Protected Orchestrated Overlay Link (POOL): The Only Place Where Cowboys Can Water Their Horses* | The protocol's own external specification, and the place the RFC references above are normative for POOL rather than merely cited. `architecture-description.md` §1 deliberately scopes the draft *out* of the architecture description while the views describe it. | `ietf/draft-davis-pool-0{0,1,2,3}.{xml,txt,html}`; `README.md:316`; `docs/architecture/architecture-description.md` §1's does-not-cover list (`:47-55`) |

> **On the two rows above.** Two naming points, both recorded rather than
> smoothed over.
>
> **The dual prefix.** *ISO/IEC/IEEE* is a publication convention, not a second
> edition: one standard, two designations. This file cites 42010, 42020 and 42030
> under the repo's dual designation throughout, and the row titles below are the
> titles the store's copy actually carries.
>
> **42020's title.** The store's copy (`C:/Users/adavi068/papers/42020/text/`)
> carries the running title *Software, systems and enterprise — Architecture
> processes* (`009-0-8-limitations.md:21-22`). The phrase *Architecture
> description process reference model* appears in none of its 133 clause files,
> though 42020 0.5 does provide "a process reference model defined according to
> the ISO/IEC TR 24774 guidelines" (`006-0-5-reference-model-for-processes.md`).
> So the longer subtitle describes the document but is not a title any edition on
> disk carries; `architecture-description.md:8-13` now says so itself — it names
> 42020 by the running head and records that the subtitle is on no edition,
> because "…Architecture description" is 42010's — and `conformance.md:13-14`
> follows 42020 "as a **process reference model**" per clause 0.5 rather than by
> that subtitle. The 42020 row above names both.

## 2. Informative

A reference is informative here when removing it would leave a claim
unreadable but not wrong — the source of an idea, a naming convention, or a
framing a document borrows.

| Standard | Edition/year | Title | Used for | Where cited |
|----------|--------------|-------|----------|-------------|
| ISO/IEC/IEEE 15288 | 2023 | *Systems and software engineering — System life cycle processes* | Where POOL's architecture sits in the technical process group, and the process whose Project Planning / Risk Management / Configuration Management processes 42020 clauses 7.4.3 and 11.4.3 delegate to. | `docs/architecture/architecture-description.md:119`; `C:/Users/adavi068/papers/42020/text/037-5-1-general.md`, `104-11-…` (42020's own use of it) |
| ISO/IEC/IEEE 12207 | 2017 | *Systems and software engineering — Software life cycle processes* | The software life-cycle processes: implementation and verification activities, and the Decision Management / Risk Management processes 42020 11.4.3 names as the guide. | `docs/architecture/architecture-description.md:120` |
| ISO/IEC 25000 | (no year given, in the store or in `quality.md`) | *Software engineering — SQuaRE — Quality model framework* | The framework `quality.md` §1.1 borrows instead of inventing one: the characteristic → sub-characteristic → measure breakdown structure. 42020 E.6.5.2's Figure E.4 is it. | `docs/architecture/quality.md:21,27`; `C:/Users/adavi068/papers/42020/text/121-e-6-5-…:E.6.5.2` |
| ISO/IEC 25020 / 25021 | (no year given, in the store or in `quality.md`) | *SQuaRE — Quality measurement* / *Measurement reference model* | The measurement reference model behind `quality.md` §2's measure column: element, objective, property, method. 42020 E.6.5.5 names 25020 and reproduces 25021's model as Table E.4. | `docs/architecture/quality.md:30`, `:67-70` and §6's **G-7** row; `C:/Users/adavi068/papers/42020/text/121-e-6-5-…:E.6.5.5` |
| ISO/IEC 25012 | 2008 | *Software engineering — SQuaRE — Data quality model* | The journal and telemetry records. 42020 E.6.5.4's Table E.3 is the fifteen-characteristic model, split inherent vs system-dependent; POOL's audit journal is a system-dependent-quality artefact (Accuracy, Completeness, Traceability, Compliance). | `docs/architecture/architecture-description.md:122`; `C:/Users/adavi068/papers/42020/text/121-e-6-5-…:E.6.5.4` |
| ISO/IEC/IEEE 26531 | (no year given in the citation) | *Content management for product data* | The audit journal's role as content management for the product's own change record. **Cited without an edition** in `architecture-description.md` §2 — the only ISO reference in the tree with no year, which is a defect in that table rather than in this one. | `docs/architecture/architecture-description.md:123` |
| ISO/IEC/TR 24774 | (informative, via 42020) | *Life cycle management — Guidelines for process description* | The guidelines 42020's own process reference model is written to. POOL does not use it directly; it is recorded so a reader tracing 42020 knows where the PRM construct comes from. | `C:/Users/adavi068/papers/42020/text/006-0-5-reference-model-for-processes.md:0.5` |
| Clean Architecture / the Dependency Rule | Robert C. Martin, 2017 | *Clean Architecture: A Craftsman's Guide to Software Structure and Design* | **The origin of the layering itself.** The five layers `model.toml` declares and the Dependency Rule `check-architecture.sh` enforces are Martin's, borrowed; the *labels* (`interface`, `container`, `component`, `framework`, `frame`) are POOL's, not his (Entities / Use Cases / Interface Adapters / Frameworks & Drivers). Cited for "Independent of Frameworks" and for the Dependency-Inversion port pattern. | `common/pool_crypto_policy.h:4,14`; `common/pool_state.c:4`; `common/pool_state.h:6`; `linux/pool_internal.h:390`; `linux/pool_session.c:397`; `linux/pool_sysinfo.c:16`; `docs/architecture/model.toml:98`; `docs/architecture/overview.md:22,43,73`; `docs/architecture/protocol-architecture.md:53`; `docs/architecture/viewpoints.md` V-01 anti-claim; `.github/copilot-instructions.md:89` ("Follow Clean Code Principles (Robert C. Martin)") |
| SAMM typed-architecture modelling | `jos_5749` | Chinese software-architecture research, Journal of Systems/Software typed-architecture modelling | The **typed layer model** as a method: a machine-readable layer declaration plus a linter that rejects an outward or layer-skipping dependency. This is the whole of `model.toml`, the traceability matrix and RT-X01. | `docs/architecture/model.toml:1,4`; `docs/architecture/traceability.md:12-14`; `docs/architecture/overview.md:81`; `scripts/check-architecture.sh:1-4`; `common/pool_crypto_policy.h:28`; `spec/RUNTIME_INTEGRITY.md:545,560`; `tests/features/runtime_integrity.feature:193,217`; `tests/steps/runtime_integrity_steps.go:902,1314` |
| The Chinese software-architecture research (companion paper) | `jos_6822` | — | **Aspirational — nothing in the tree cites it.** `architecture-description.md` §2 and the `model.toml` header were expected to cite it alongside `jos_5749`; a search of every non-generated file returns zero hits for `jos_6822`. Either the citation was intended and lost, or the row does not belong. See §5. | *(none)* |
| ISO/IEC 33002 / 33004 | (informative, via 42020) | *Process assessment* | 42020 0.5 says its PRM "is useful to support process assessment as specified in ISO/IEC 33002", and Annex A.2.7 names 33004 for PRM specification. POOL performs no process assessment; recorded so the absence is deliberate. | `C:/Users/adavi068/papers/42020/text/006-0-5-…`, `105-annex-a-…:A.2.7` |
| ISO 21500 / 21505 | (informative, via 42020) | *Guidance on project management* / *Guidance on governance* | Named by 42020 7.4.1c, 11.4.1e and 11.4.2k as guidance for the charter and the plan. POOL has no charter, which is why 42020 clause 7 scores *Implicit* in `conformance.md` §3. | `C:/Users/adavi068/papers/42020/text/058-7-4-1-…`, `104-11-…` |
| ISO/IEC 15704 | 2000 | *Industrial automation systems — Requirements for enterprise-reference architectures and methodologies* | 42020 Annex D says 42020 "refines the Enterprise Reference Architecture of ISO 15704". POOL is not an enterprise architecture; recorded as the reason 42020's governance clauses fit awkwardly at this scale. | `C:/Users/adavi068/papers/42020/text/109-annex-d-…` |
| Boehm's quality model and ontology | 1978 / 2015 — from Bibliography `[41]` and `[48]`, which are the only years on disk; E.6.4's clause text gives none | *Characteristics of Software Quality*, Edition 2, North-Holland, 1978 (`[41]`, six authors, "Boehm et al." in E.6.4); *An initial Ontology for System Qualities*, 25th INCOSE Symposium, 2015 (`[48]`) | 42020 E.6.4's alternative to SQuaRE. E.6.4's body cites **"Boehm and Nupul [48]"** for the ontology while Bibliography `[48]` names the second author **Kukreja N.** — 42020 contradicts itself, and this row follows the Bibliography and says so. POOL uses SQuaRE (25010/25012/25020) and not Boehm's; recorded because E.6.3's Table E.1 attributes Coherence, Completeness and Conceptual integrity to `[56]`, which is Bass/Clements/Kazman, *Software Architecture in Practice*, 2003 — not Boehm. | `C:/Users/adavi068/papers/42020/text/119-e-6-3-…:Table E.1`, `120-e-6-4-…:E.6.4`, `130-bibliography.md:[41],[48],[56]` |

## 3. Which table is authoritative

`architecture-description.md` §2 ("Normative references (POOL's own list —
42020 clause 2 has none; 42010 clause 4.2 unverified)") and this file's §1 are
the same list at two granularities, and they
already disagree in one way worth naming: **§2 of
`architecture-description.md` calls all eight of its rows normative**,
including 15288, 12207, 25012 and 26531, which this file classifies as
informative because nothing in the code depends on them. That is not an
error — 42010's own clause-4.2 "normative references" means "references a
conforming description must satisfy", and a process standard can be
normative in that sense while being informative in the dependency sense used
here. The rule adopted is:

- `architecture-description.md` §2 is authoritative for **what the
  architecture description conforms to**.
- This file is authoritative for **what the repository is built against**,
  and it splits that into normative (the code) and informative (the ideas).
- When they disagree, the disagreement is recorded here rather than
  silently resolved.

One further asymmetry to preserve: **42020 clause 2 says "There are no
normative references in this document."** 42020's normative/informative
split is about *its* dependencies, not about how a user should classify
them. POOL's split is by dependency, and is labelled as such.

## 4. Non-ISO references kept for continuity

| Reference | Used for | Where cited |
|-----------|----------|-------------|
| Clean Architecture — Robert C. Martin | The Dependency Rule the layering comes from, and the Dependency-Inversion port pattern. The **labels** are POOL's. | `common/pool_crypto_policy.h:4,14`; `common/pool_state.{c,h}`; `docs/architecture/model.toml:98`; `docs/architecture/overview.md:43,73`; `.github/copilot-instructions.md:89` |
| SAMM typed-architecture modelling (`jos_5749`) | The method `model.toml` instantiates: a typed layer declaration plus a linter that rejects drift. Also the traceability matrix. | `docs/architecture/model.toml:1,4`; `docs/architecture/traceability.md:12-14`; `scripts/check-architecture.sh:1-4`; `spec/RUNTIME_INTEGRITY.md:545,560`; `tests/features/runtime_integrity.feature:193,217`; `tests/steps/runtime_integrity_steps.go:902,1314`; `docs/architecture/overview.md:81` |
| Chinese software-architecture research (`jos_6822`) | *Aspirational.* Expected beside `jos_5749` in the `model.toml` header; **zero hits** in the tree. See §5. | *(none — the expectation is the only citation)* |
| FIPS 203 (ML-KEM-768) | The post-quantum KEM: sizes (Table 2), KeyGen/Encaps/Decaps (§7.1–7.3), the `coins` convention, and total Decaps. | `linux/pool_mlkem.h:2,7,20,80,142,165,175,186`; `spec/SECURITY.md:440,495`; `README.md:11,280`; `COMPLETION_PLAN.md:175,216`; `windows/driver/pool_km_crypto.c:80,131`; `docs/architecture/protocol-architecture.md:186` |
| RFC 7748 (X25519) | The fixed key agreement, and its §6.1 vector as the load-time self-test. | `.github/workflows/attestation.yml:68`; `spec/BEHAVIORAL_NUMBERS.md:139`; `tools/pool_behavioral_number/main.go:91`; `windows/driver/pool_km_crypto.c:12,471,514,521`; `windows/pool_win_platform.c:376`; `ietf/draft-davis-pool-03.txt:1340,1362` |
| RFC 8439 (ChaCha20-Poly1305) | The fixed AEAD, and its §2.8.2 vector. | `windows/driver/pool_km_crypto.c:13,593`; `windows/README.md:224`; `ietf/draft-davis-pool-03.txt:1378` |
| RFC 7539 | The same §2.8.2 vector, as the *spec* names it. A live inconsistency with RFC 8439, which the code uses — recorded in §5. | `spec/BEHAVIORAL_NUMBERS.md:103` |
| RFC 5869 (HKDF-SHA256) | Key derivation, its 255 × HashLen output ceiling (RT-C05) and its default salt. TC1 is the attestation vector. | `linux/pool_crypto.c:882,899,973`; `.github/workflows/attestation.yml:61`; `spec/BEHAVIORAL_NUMBERS.md:123`; `windows/driver/pool_km_crypto.c:12,582`; `ietf/draft-davis-pool-03.txt:1357` |
| RFC 8032 (Ed25519) | The one signature scheme, for v2 node identity; §7.1 test 1 is the self-test. | `linux/pool_crypto.c:112`; `windows/driver/pool_km_crypto.c:12,427,459`; `tests/unit/test_v2_identity.c`; `tests/vectors/gen-hs2-vectors.mjs`; `windows/README.md:224` |
| RFC 4231 (HMAC-SHA-256) | The fixed packet MAC; Test Case 2 is the vector both the module and the driver check. | `linux/pool_crypto.c:61,439,492`; `windows/driver/pool_km_crypto.c:12,372,389`; `.github/workflows/attestation.yml:47`; `spec/BEHAVIORAL_NUMBERS.md:90`; `COMPLETION_PLAN.md:165` |
| FIPS 180-2 (SHA-256) | The hash under the journal chain, the HKDF, the behavioural numbers and the `.text` checksum. | `windows/driver/pool_km_crypto.c:13,543` |
| POSIX (The Open Group) | The socket/file semantics the shim intercepts and the platform layer assumes; the `_POSIX_C_SOURCE` feature-test rule for `readlink()`. | `common/pool_integrity.h:67,71`; `README.md:205`; `spec/MIGRATION.md:52`; `ietf/draft-davis-pool-03.txt:893` |
| IETF draft `draft-davis-pool` | The protocol's external specification, and the RFC set that is normative for POOL. | `ietf/draft-davis-pool-0{0..3}.{xml,txt,html}`; `README.md:316`; `docs/architecture/architecture-description.md` §1's does-not-cover list (`:47-55`) |
| godog / Cucumber-Gherkin | The BDD runner and the scenario syntax every feature file uses. Not a standard, but the notation `tests/features/*.feature` is written in and `behavioural-tests.yml` gates on its undefined-step count. | `.github/workflows/behavioural-tests.yml:5-46`; `tests/steps/godog_test.go`; `docs/architecture/traceability.md` (every "Scenario" cell) |
| TOML | The notation `model.toml` is written in, and the reason CR-4 exists. The linter has **no TOML parser** and reads it with `sed`, so "valid TOML" is asserted by CR-4 and enforced by grep only — see `conformance.md` D-2. | `docs/architecture/model.toml:18` (`schema = "pool.architecture.v1"`); `scripts/check-model-consistency.sh:43-45`; `docs/architecture/architecture-description.md` CR-4 |

## 5. Expected and absent

A reference is listed above only if a file cites it. These were looked for
and are **not** cited anywhere in the tracked tree — with two entries at the
end that are the mirror case: a reference that *is* cited, by one file only,
where a second file cites the same thing under a different name.

- **`jos_6822`.** The `model.toml` header says "Derived from Chinese
  software-architecture research (jos_5749 SAMM typed-architecture
  modelling)", and `architecture-description.md` §2 was expected to carry the
  companion paper alongside it, and AD §2's reference table (`:114-123`) has no
  `jos_` row at all. Outside this register and its scratch copy the search
  returns **zero** hits for `jos_6822`. Either add the citation or drop the
  expectation; a research reference named in a header comment and cited
  nowhere is the kind of dangling claim this file exists to catch.
- **A 25020 measure element.** 42020 E.6.5.1 names the SQuaRE family as
  **25000, 25010, 25012 and 25020** — 25001 is not a member, and 25021
  appears only as the title of E.6.5.5's Table E.4. All four are cited in
  the tree now (`quality.md:21,27-30`), so 25000 and 25020/25021 have rows
  in §2 and this bullet is no longer about their absence. What is *still*
  absent is a 25020 **measure element**: `quality.md` §2's rows name a
  measure and a method but no numerical rule or scale, which is three of
  25020's four required columns. That is **G-7** (`quality.md:67-70` and §6's
  G-7 row), open.
- **ISO/IEC/IEEE 15289 (content of life-cycle information items).** 42020
  names it in clause **0.8 (Limitations)** — "ISO/IEC/IEEE 15289 addresses
  the content for life cycle process information items (documentation)"
  (`009-0-8-limitations.md:16`) — and *not* in its Bibliography, which does
  not list it. A conformance statement about *documents* is the obvious
  place POOL would cite it. It is not.
- **42010's clause numbers.** `architecture-description.md` §1's note
  (`:57-101`), §3's and §7's headings, and `decisions/ADR-0003-iso-42010-conformance.md`
  all point here for which 42010 clause numbers are verified, and the
  answer is: **none of them**. 42010's text was never textified into the
  store, so every 42010 clause number in the tree — 4.2, 5.3, 5.4, 5.5,
  5.6, 5.10 and 42010's "Table 1" — is carried from a secondary account.
  Two 42010 clause numbers *are* quoted on disk, both inside 42020's own
  source notes: **3.1** (`014-3-2-architecting.md:15`) and **3.3**
  (`017-3-5-architecture-description.md:8`), each marked "modified". Per
  ADR-0003's first rule those numbers stay marked *not independently
  verified* rather than being asserted; `conformance.md` §4's **D-9** and
  `viewpoints.md` §1 are where that marking is written into the documents.
- **42010's year — §1 and this list now say the same thing.** The
  `docs/architecture/` tree cites "42010:2022" (`architecture-description.md:3`,
  `:103` and `:116`, `conformance.md:5`, `ADR-0003:11,47`). That year is **unsourced in the
  store**: the only 42010-era text on disk is 42020:2019, whose own 3.5
  SOURCE reads `ISO/IEC/IEEE 42010:2011, 3.3` and whose 3.2 SOURCE reads
  `ISO/IEC/IEEE 42010:2011, 3.1`, and whose Bibliography `[29]` cites 42010
  *undated*. On-disk evidence therefore points to **42010:2011**, and the
  only year the store supports is the one this file does not prefer. So the
  disagreement is stated, not resolved: §1's row reads "2022 as the tree
  cites it; on-disk evidence points to 2011", and the "42010:2022"
  citations elsewhere are left as they are rather than silently rewritten,
  because closing the year is a change to every file that names it — and
  ADR-0003, which chose 42010:2022 as its constraint, is one of them.
- **RFC 7539 and RFC 8439 — one vector, two numbers.** Both are cited, for
  the *same* ChaCha20-Poly1305 §2.8.2 vector, by different files: the spec
  side says RFC 7539 (`spec/BEHAVIORAL_NUMBERS.md:103`) and the code side
  says RFC 8439 (`windows/driver/pool_km_crypto.c:593`, "the RFC 8439
  section 2.8.2"). RFC 8439 supersedes RFC 7539 and the vector is identical,
  so nothing is wrong — but a reader following one citation cannot find the
  other's name in the file they open. §1's RFC 7539 row and §4's carry the
  pointer. Closing it means one edit to `BEHAVIORAL_NUMBERS.md`, and that
  file is not owned by this register.
- **ML-DSA / FIPS 204.** The tree has ML-KEM (FIPS 203) and no signature
  standard beyond Ed25519; there is no ML-DSA row because nothing cites one.
- **A POOL product standard.** There is none. `spec/PROTOCOL.md` is a
  protocol specification, not a conformance target for the architecture
  description — which is why `conformance.md` §1 claims conformance of the
  *description* and not of the product.

## 6. How to add a reference

1. **A file in the repository must cite it first.** A reference with no
   citation in the tree is aspirational; it goes in §5 with the reason, not
   in §1 or §2 where it would read as settled.
2. **The citation must name a clause, a section, a table or a test-vector
   number** — not the standard alone. "FIPS 203 §7.2" and "RFC 5869 TC1" are
   citable; "the FIPS" is not. `linux/pool_mlkem.h:165` is the model:
   *"Generate a keypair from 64 coins (FIPS 203 §7.1)."*
3. **Classify it by dependency, not by the standard's own split.** If a
   constant, vector, size or state transition in the code would be wrong
   without it, it is normative (§1). If it is the source of an idea or a
   framing, it is informative (§2). Say which, because the two answers
   differ and `architecture-description.md` §2 answers differently (§3).
4. **Give an edition and a year**, or write "no year given" as this file
   does for 26531. An unversioned ISO citation is a defect in the citation.
5. **Then update `architecture-description.md` §2** so the two tables agree,
   and record any disagreement in §3 above rather than in a footnote.
6. **Never cite a clause from memory.** Where the standard's text is on
   disk — as 42020's is, at
   `C:/Users/adavi068/papers/42020/text/`, one file per clause — read it.
   Where it is not, say "clause number not verified" rather than inventing
   one. `viewpoints.md` §1 does this for *model kind*, *correspondence rule*
   and *rationale*, and `conformance.md` §4's **D-9** does it for 42010's
   own numbering; cite the D-id rather than a line number, because that
   file grows.
