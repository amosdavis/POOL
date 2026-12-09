# POOL Stakeholders and Concerns

> This is the stakeholder register that ISO/IEC/IEEE 42010:2022 requires of
> an architecture description, together with the concern register its views
> are built against. Two marks on the citation, both recorded in
> [`architecture-description.md`](architecture-description.md) §1's note:
> 42020's Bibliography entry [29] gives 42010 no year, so the `:2022` is the
> edition this tree means rather than one this workspace evidences; and the
> clause number this register used to cite, `5.3`, is carried from a secondary
> account. The requirement itself is verified — **42020 8.4.3 f)** asks the
> architect to *"Identify stakeholders and their concerns corresponding to
> each of these problems and opportunities"*, and **42020 8.4.8 d)** asks for
> the stakeholders and concerns "with respect to the architecture views and
> models" that this register's §2 pairs up.
>
> §1 lists the stakeholders; §2 lists eighteen concerns, each phrased as one
> question a stakeholder actually asks, each
> owned by at least one viewpoint in [`viewpoints.md`](viewpoints.md), and each
> answerable from a file in this repository rather than from an intention. The
> rule that keeps the register honest is `architecture-description.md` §9.1:
> **a new concern names the viewpoint that answers it**, and a concern whose
> viewpoint cell reads "none yet" is an orphan rather than a gap to be lived
> with. §3 proves every concern is closed by something runnable or reviewable,
> and §4 logs every change to this file so the register ages the way
> `spec/RUNTIME_INTEGRITY.md`'s failure modes do — by dated entry, not by
> silent edit.

## 1. Stakeholders

"Represented by" names the file or the role that speaks for the stakeholder
today. Where POOL has no representative — the adopter, the relay operator —
that is the point of the row: the register exists to make an unrepresented
interest visible before it becomes a defect.

| ID | Stakeholder | Interest in POOL | Represented by |
|----|-------------|------------------|----------------|
| S-01 | Node operator | Runs `pool.ko` or `pool.sys` on a host and needs to know whether the peer lied, whether the module still reports what it did at load, and what to do when it does not. | `spec/RUNTIME_INTEGRITY.md`; `spec/OPERATORS.md`; `/proc/pool/*` via `linux/pool_sysinfo.c` |
| S-02 | Protocol designer | Changes the wire format or the crypto suite without silently breaking a peer, and without adding a second code path that escapes the self-tests. | `spec/PROTOCOL.md`; `common/pool_crypto_policy.h`; `ietf/draft-davis-pool-03.xml` |
| S-03 | Kernel / platform maintainer | Keeps three platform builds green — `linux/` against kernel headers, `windows/driver/` against the WDK, `macos/` against Darwin — and needs the layering to stay mechanical rather than remembered. | `docs/architecture/model.toml`; `scripts/check-architecture.sh` |
| S-04 | Security reviewer | Reads the threat model, finds what breaks it, and classifies a finding against a fixed suite that has no fallback to argue about. | `spec/SECURITY.md` §1.1–§1.3; `spec/RUNTIME_INTEGRITY.md` §1.3 and §3 |
| S-05 | Adopter (legacy TCP application) | Has a TCP application and no budget for a rewrite, and wants to know what it must change and how to undo it. | `spec/MIGRATION.md`; `bridge/pool_bridge.c`; `shim/pool_shim.c` |
| S-06 | Packager / distribution maintainer | Builds the DKMS module, the MSI and the launchd job, and needs the encoded paths, the hardening flags and a reproducible SBOM to survive a kernel bump. | `debian/pool-dkms.dkms`; `debian/rules`; `windows/pool.wxs`; `macos/com.pool.protocol.plist` |
| S-07 | CI maintainer | Owns the workflows and the repository gates, and needs a gate to fail for a reason it names. | `.github/workflows/`; the root `Makefile` |
| S-08 | IETF reviewer | Reads `draft-davis-pool` for interoperability and for the sections a reviewer expects quoted from a specification rather than inferred from a source file. | `ietf/draft-davis-pool-03.xml`; `ietf/README.md` |
| S-09 | Relay operator | Runs `pool_relay` and needs the generosity score to survive a restart and to be arguable when a peer disputes it. | `spec/OPERATORS.md`; `relay/pool_relay.c` |
| S-10 | Downstream tool author (metrics consumer) | Parses `/proc/pool/*` and publishes Prometheus series, and needs a kernel column change to be a named failure rather than a mislabelled metric. | `tools/pool_exporter.py`; `linux/pool_sysinfo.c` |
| S-11 | The overlay attacker (negative stakeholder) | The adversary of `spec/RUNTIME_INTEGRITY.md` §1.3: modifies loaded code, intercepts the memory bus, and tries to falsify the evidence the system publishes about itself. 42010 admits an adversary as a concern source, and here it is the reason §3 exists. | `spec/RUNTIME_INTEGRITY.md` §1.3 and §2 |
| S-12 | Future maintainer of the decision log | Has to reconstruct, in two years, why a constraint exists — so that removing it is a decision and not an accident. | `docs/architecture/decisions/`; `spec/RUNTIME_INTEGRITY.md` §3 |

## 2. Concerns

Each row is one question. The "Viewpoint" column names the convention the
answering view is built under (V-01…V-07, defined in `viewpoints.md` §2);
"Where answered" gives the file that answers it today, with a line number or
section title wherever the file is long enough to need one. Which ADR
answers a concern is **not** decided here: each ADR file's own
`Concerns:` header decides it, and `architecture-description.md` §5 and
`decisions/README.md`'s index are the two copies of it. As those headers
stand today the pairings are C-01, C-04 → ADR-0001; C-01, C-02, C-03,
C-04, C-08, C-10 → ADR-0003; C-05, C-06, C-07 → ADR-0004; C-09, C-11 →
ADR-0002 and ADR-0005; C-09, C-13, C-14, C-18 → ADR-0006 — so the
register and the decision log cannot disagree about which concern an ADR
answers, because neither is the source of the pairing.

| ID | Concern | Stakeholders | Viewpoint | Where answered |
|----|---------|--------------|-----------|----------------|
| C-01 | Which algorithms does a session use, and how is that made a rule rather than a default? | S-02, S-04, S-11 | V-04, V-05 | `common/pool_crypto_policy.h` (`POOL_POLICY_NO_NEGOTIATION`, :59); `.github/copilot-instructions.md:16` ("Crypto Suite Policy"); ADR-0001 |
| C-02 | Can a peer that does not speak this version or suite still complete a handshake, and what does a refusal cost? | S-02, S-05, S-08 | V-04 | `tests/features/kernel_module.feature:195` ("A peer on another protocol version is refused, not negotiated"); `tests/features/bridge_version.feature` |
| C-03 | What does the system do when a primitive is unavailable at load time? | S-02, S-03, S-04 | V-05 | `common/pool_crypto_policy.h` (`POOL_POLICY_FAIL_HARD`, :67); `spec/RUNTIME_INTEGRITY.md` §2.1 (RT-C03); `tests/features/runtime_integrity.feature:22` |
| C-04 | Do two POOL implementations written independently agree on the wire format? | S-02, S-08, S-10 | V-04 | `spec/PROTOCOL.md` §2 ("Packet Format") and §13.1 ("Nonce Construction (P01)"); `bridge/pool_bridge.c`; `tests/features/bridge_version.feature` |
| C-05 | What makes us believe a built binary still behaves as the source says? | S-01, S-04, S-11, S-12 | V-03 | `docs/architecture/traceability.md` ("Coverage rule"); ADR-0004; `tests/unit/Makefile:122` (`check`) |
| C-06 | What happens when a crypto primitive is modified after its self-tests passed? | S-01, S-04, S-11 | V-03, V-05 | `spec/RUNTIME_INTEGRITY.md` §2.1 (RT-C01, RT-C02) and §3 (tenets T1, T2); `tests/features/runtime_integrity.feature:8` |
| C-07 | How is a state change proved not to have been rewritten after the fact? | S-01, S-04, S-09 | V-03, V-05 | `spec/RUNTIME_INTEGRITY.md` §2.3 (RT-A01, RT-A02) and §3 (T5, T7); `tests/features/phase1.feature:29` (MISC-01) |
| C-08 | What does the observability surface report, and where is it wrong? | S-01, S-10 | V-02, V-06 | `linux/pool_sysinfo.c`; `tools/pool_exporter.py` (`SESSION_COLUMNS`, :36); `spec/RUNTIME_INTEGRITY.md` §2.3 (RT-A01, procfs falsification) |
| C-09 | Which layer may depend on which, and how is that enforced? | S-03, S-12 | V-01 | `docs/architecture/model.toml` (`[layers]`, `[mapping]`); `docs/architecture/overview.md` ("Layered architecture"); ADR-0002, ADR-0005 |
| C-10 | Why is the tree still laid out by operating system rather than by layer? | S-03, S-06, S-12 | V-01, V-07 | `docs/architecture/overview.md` ("Why the directories are still OS-named"); ADR-0002 |
| C-11 | Where does a cross-layer dependency go when no inward edge exists? | S-03, S-12 | V-01 | `docs/architecture/model.toml` (`[ports]`); `scripts/check-architecture.sh:105` (`PORTS`); ADR-0005 |
| C-12 | Does this build on Linux, Windows and macOS/BSD, and what does each platform give up? | S-03, S-06 | V-01, V-07 | `.github/workflows/kernel-build.yml`; `windows-build.yml`; `macos-build.yml`; `debian-package.yml`; `tests/features/windows.feature`; `tests/features/macos_bsd.feature` |
| C-13 | What does the architecture description claim, and against which clause is it claimed? | S-12, S-04 | V-03 | `docs/architecture/conformance.md`; ADR-0003, ADR-0006 |
| C-14 | Where is a decision recorded, together with the options it rejected? | S-12, S-03, S-04 | V-03 | `docs/architecture/decisions/`; ADR-0003, ADR-0006; `spec/RUNTIME_INTEGRITY.md` §3 ("Design Tenets") |
| C-15 | What must I change to adopt POOL, and how do I revert? | S-05, S-09 | V-04 | `spec/MIGRATION.md` ("Rollback at Every Phase"); `shim/pool_shim.c`; `tests/features/shim.feature` |
| C-16 | How much does encryption cost in throughput and latency, and on what hardware? | S-01, S-05 | V-06 | `README.md` ("500 MB benchmark", "Test Results"); `docs/architecture/quality.md` §4 |
| C-17 | How is a vulnerability triaged, disclosed and patched? | S-04, S-01 | V-05 | `spec/SECURITY.md` §1.1–§1.3 |
| C-18 | Which of the documented gaps are closed, and which are still open? | S-07, S-12 | V-06, V-07 | `architecture-description.md` §8 (G-1…G-6); `quality.md` §6 (G-1…G-18); `conformance.md` §4 (D-1…D-9) |

## 3. Concern → verification closure

A concern is **closed** when at least one of these exists in the tree and can
be run or read: a BDD scenario in `tests/features/`, a C unit test under
`tests/unit/`, a linter rule, a spec section carrying a named obligation, or a
recorded decision. It is closed **by review** when the only artefact is prose.
The table gives the strongest closure available and marks the weak ones rather
than rounding them up.

| Concern | Closure | How it is exercised |
|---------|---------|---------------------|
| C-01 | Machine + review | `common/pool_crypto_policy.h` declares `POOL_POLICY_NO_NEGOTIATION` (:59), `POOL_POLICY_FAIL_HARD` (:67) and `POOL_POLICY_CONSTANT_TIME_AUTH` (:74); `.github/copilot-instructions.md:16` states the rule; ADR-0001 records the decision. No linter enforces the *text* — `spec/RUNTIME_INTEGRITY.md`'s RT-X01 entry says so itself: "RT-X01 catches the structural form". |
| C-02 | Machine | `tests/features/kernel_module.feature:195` sends a version-1 INIT and asserts `VERSION_MISMATCH` and that no session is created. The refusal is the point: no negotiation step is reached, so no puzzle work is spent on a peer that cannot be served. |
| C-03 | Machine | `tests/features/runtime_integrity.feature:22` (RT-C03: `pool_crypto_gen_keypair should fail hard without curve25519 KPP`); `spec/RUNTIME_INTEGRITY.md`'s RT-C03 entry names `-EACCES`/`-ENODEV` as the adapters' translation of the policy. |
| C-04 | Machine + review | `spec/PROTOCOL.md` §2 fixes the 80-byte header and §13.1 fixes the nonce layout; `bridge/pool_bridge.c` is the only cross-version path; `tests/features/bridge_version.feature` pins the `--pool-version` contract. Review remains for agreement between two *independent* implementations, which POOL has not yet had — the kernel engine, `pool.sys` and the Darwin daemon are one protocol behind three adapters, not three implementations. |
| C-05 | Machine | The T2 scenario `T2 - Behavioral Verification is specified` (`tests/features/runtime_integrity.feature:272`) plus the six C unit tests `tests/unit/Makefile:122` builds and runs — `test_v2_identity`, `test_credit`, `test_replay`, `test_pqc`, `test_wfp_ports`, `test_tko_verdict` — from `tests.yml` and `behavioural-tests.yml`. `test_tko_verdict` INCLUDEs `linux/pool_takeover.c` and calls the real `pool_tko_verdict()` rather than grepping for it, which is the register's clearest instance of the tenet. |
| C-06 | Machine | T1 and T2 scenarios, plus RT-C01…RT-C06 each carrying a named scenario in `tests/features/runtime_integrity.feature` (Category 1, from `:7`), mapped row by row in `docs/architecture/traceability.md`. |
| C-07 | Machine | RT-A01…RT-A04 scenarios (Category 3 of the same file) plus `tests/features/phase1.feature:29` (MISC-01), which asserts an unhashed journal entry carries the degraded sentinel and that the marker is published to procfs. |
| C-08 | Machine | `tools/pool_exporter.py --self-test` pins both parsers to the kernel's exact column layouts (`SESSION_COLUMNS` at `:36`, `TELEMETRY_COLUMNS` at `:59`) without a Linux host, and names an arity mismatch on stderr instead of mislabelling a row; `linux/pool_sysinfo.c` owns the producer side. RT-A01 is the recorded case of the surface being wrong in the first place. |
| C-09 | Machine | `scripts/check-architecture.sh` (RT-X01) rejects an outward or layer-skipping `#include` and exits 2 on an include it could not resolve; `scripts/check-model-consistency.sh` fails when `model.toml` and the linter's hand-copied `RANK`/`MAPPING`/`PORTS` tables disagree in either direction. Both run in `.github/workflows/kernel-build.yml`, before any build step. |
| C-10 | Review only | The reason lives in prose — `docs/architecture/overview.md`'s "Why the directories are still OS-named" — and in ADR-0002. Nothing lintable states it, and nothing needs to: the constraint is factual, since `linux/Kbuild`, `debian/pool-dkms.dkms` and the service units encode the paths. |
| C-11 | Machine | `docs/architecture/model.toml` `[ports]` declares six ports; `scripts/check-architecture.sh` admits an include that targets one (`PORTS` table at `:105`) and `check-model-consistency.sh` requires the two port sets to match in both directions. Its `PUBLIC_CONTRACT` table keeps `linux/pool.h` distinguishable from a declared port. |
| C-12 | Machine | Four workflows build the three platforms (`kernel-build.yml`, `windows-build.yml`, `macos-build.yml`, `debian-package.yml`), and `tests/features/windows.feature` and `tests/features/macos_bsd.feature` assert the service and the daemon. What each platform gives up is recorded in prose: `spec/RUNTIME_INTEGRITY.md` §2.6 for the Windows kernel path, `docs/linux-any-port.md` for the Linux takeover path. |
| C-13 | Review only | `conformance.md` is itself the artefact. 42020 8.4.8 l) requires the description and 42010 requires the conformance statement (clause number unverified — `architecture-description.md` §1's note); no tool checks that it is true, which is why §4 of that file lists the departures instead of leaving them implicit. |
| C-14 | Machine (weakly) | `decisions/README.md` fixes the template and the numbering rule, and `architecture-description.md` §5 indexes the log. Nothing verifies that an ADR actually names the concerns it claims to answer, so the linkage in §2 above is itself a review artefact. |
| C-15 | Machine | `tests/features/shim.feature` (accept passthrough, non-blocking I/O, IPv6, module reload), `tests/features/bridge.feature`, and `spec/MIGRATION.md`'s "Rollback at Every Phase"; `POOL_SHIM_FALLBACK` and `POOL_SHIM_PORTS` are the adoption escape hatches. |
| C-16 | Machine (one number) | `README.md` records 524,288,000 bytes in 172.82 s = 24.3 Mbps under ChaCha20-Poly1305 and HMAC-SHA256, with host, hypervisor and guest configuration in the table above it. It is the only throughput figure in the tree, no CI job re-measures it, and `quality.md` §4 is where a target would be written. |
| C-17 | Review only | `spec/SECURITY.md` §1.1 (four severities), §1.2 (acknowledge → disclosure timelines) and §1.3 (POOL-specific triage criteria: crypto primitive, kernel vs userspace, network reachability, session scope, rekey interaction) are obligations on a person, not on a build. |
| C-18 | Machine (partial) | Four of the six, and not all of them closed. **G-3** is closed by an artefact that exists — `scripts/check-traceability.sh`, which runs from `make check` and is the named step "Traceability correspondence check (scripts/check-traceability.sh)" in `.github/workflows/kernel-build.yml`, whose `paths:` filter carries the script and `tests/features/**`. **G-6** is closed by a section that exists — `architecture-description.md` §6, which names the evaluator, the criteria and the method. **G-1 is half closed**: the *file* is fixed, `model.toml` being valid TOML with the duplicate keys and the pasted comment block gone, but the *parse* that would enforce it is still absent, so CR-4 is stated rather than run. **G-5 is open** — CR-2's four checks are set-membership, so a duplicate entry stays invisible; removing the two duplicates by hand is the fix, not the enforcement. **G-4 is open** and named — no state-machine model, although `common/pool_state.c` implements one. `architecture-description.md` §8 and `quality.md` §6 state the same four dispositions. |

**Closed by review, and only by review:** C-10, C-13, C-17, and — for the
ADR-to-concern linkage — C-14. Those are the honest limit of this register:
42010 admits prose rationale as a first-class element, but a reviewer cannot
lint an argument. **Closed by a single recorded measurement:** C-16. **Still
open:** G-4 in `architecture-description.md` §8, which leaves C-06's
state-machine model checked by hand, and G-5, whose duplicate-entry case no
check can see. **Half closed:** G-1, the file being fixed while the TOML parse
that would enforce it is still missing. **G-3 is closed, but only for the
`RT-`** half of C-05's coverage rule — the linter reads ids only from rows
labelled `RT-`, so the tenet half of the rule is still review.

## 4. Changes to this register

Newest first. An entry is added when a stakeholder, a concern, or a
concern→viewpoint pairing changes; the practice is borrowed from
`spec/RUNTIME_INTEGRITY.md` §2, where every failure mode carries the source
that produced it, so a reader can tell which claims were true when.

| Date | Change | By |
|------|--------|----|
| 2026-12-08 | **Corrected §3's C-18 row, which overclaimed.** It read "G-1, G-3, G-5 and G-6 are closed by an artefact that now exists", but `architecture-description.md` §8 and `quality.md` §6 both dispose G-1 as **half closed** — the `model.toml` *file* is fixed, while the TOML parse that would enforce CR-4 is still absent — and G-5 as **open**, all four of CR-2's checks being set-membership so a duplicate entry stays invisible. The row now separates the two gaps closed by an artefact or section that exists (G-3, G-6) from the one half closed (G-1) and the two open (G-4, G-5), and keeps the `check-traceability.sh` detail: it runs from `make check` and is the named `kernel-build.yml` step "Traceability correspondence check", whose `paths:` filter carries the script and `tests/features/**`. The "Still open" paragraph below the table gains G-5 and G-1 with it. No stakeholder, concern id, question, owner or viewpoint changed, so this is not one of the §4 triggers; it is logged because §3's own rule — "marks the weak ones rather than rounding them up" — was broken by the row it describes. The "Added this file" row below is corrected with it: §3 gives all eighteen concerns a closure row, which is not the same as closing all eighteen. | Drake Davis |
| 2026-12-08 | **Re-pointed the §2 ADR pairings and closed the last of the four.** Both ADR indexes had drifted from the ADR files they summarise: ADR-0003 was indexed as answering `C-13, C-14` and ADR-0004 as `C-05, C-06`, while their own `Concerns:` headers name `C-01, C-02, C-03, C-04, C-08, C-10` and `C-05, C-06, C-07`; ADR-0006 (the scope of the description) had no index row at all. The ADR file was taken as the record, §2's preamble and the C-13/C-14 rows were corrected to it, and `architecture-description.md` §5 and `decisions/README.md`'s index were corrected with it. **No concern changed id, question, stakeholder or viewpoint** — §2's table is untouched, so this entry records a pairing correction rather than one of the §4 triggers; it is logged because §2's own claim that "the register and the decision log cannot disagree" was false until now. C-07 and C-08 are now named by an ADR header for the first time. | Drake Davis |
| 2026-12-08 | **Added this file.** §1 records twelve stakeholders, including the overlay attacker (S-11) as a negative stakeholder and the future maintainer of the decision log (S-12). §2 records eighteen concerns, C-01…C-18, each owned by at least one viewpoint V-01…V-07, and reproduces unchanged the four concern pairings `architecture-description.md` §5 already routes to ADR-0001…ADR-0005. §3 gives all eighteen a closure row and names C-10, C-13, C-14 and C-17 as closed by review alone, and C-16 as closed by one recorded measurement — a row per concern is not the same as every concern being closed, and the C-18 row says which of G-1…G-6 are. This closes gap **G-2** in `architecture-description.md` §8, recorded there as "no stakeholder or concern register existed; concerns were implied by the tenets". | Drake Davis |

The entry above is therefore the register's baseline. Before 2026-12-08 the
concerns were implied by the eight design tenets in
`spec/RUNTIME_INTEGRITY.md` §3 and by the failure modes in its §2, and no file
said who cared about them or which view was obliged to answer.
