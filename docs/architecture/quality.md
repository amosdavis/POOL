# POOL Quality Model

> **This is the V-06 view** (see `viewpoints.md` §2 and
> `architecture-description.md` §3). It maps ISO/IEC 25010 product-quality
> characteristics onto measures POOL can actually take, so that "is it good?"
> has an answer that is not an adjective. Every number below is cited to a
> `file:line` in this repository. Where a claim is asserted rather than
> measured, the cell says so.
>
> A note on line numbers: `.github/workflows/*.yml` and the three linters in
> `scripts/` were being edited concurrently with this file. Workflow line
> numbers are therefore cited by *step name* with an approximate line, and the
> linter citations are against `scripts/check-architecture.sh` (284 lines),
> `scripts/check-model-consistency.sh` (182 lines) and
> `scripts/check-traceability.sh` (123 lines) as they stand — 589 lines of bash
> in total, counted with `wc -l`. Source-file
> citations under `linux/`, `common/`, `tests/` and `spec/` are exact.

## 1. The quality model in use

POOL borrows the **ISO/IEC 25000 (SQuaRE)** framework rather than inventing a
vocabulary. 42020:2019 Annex E.6.5.1 names the family members that matter
here:

| Standard | SQuaRE role | Used here for |
|----------|-------------|---------------|
| ISO/IEC 25000 | quality model framework | the characteristic → sub-characteristic → measure breakdown structure (E.6.5.2) |
| ISO/IEC 25010:2023 | system and software quality models | the eight product-quality characteristics of §2 |
| ISO/IEC 25012:2008 | data quality model | the journal and telemetry records (E.6.5.4, Table E.3) |
| ISO/IEC 25020 / 25021 | measurement reference model | the shape of each measure: element, objective, property, method (E.6.5.5) |

42020 Annex E.6.5.3.2 states that the 25010 product quality model
"categorizes a system/software product quality properties into **eight
characteristics**". Those eight are the spine of §2. Annex E.6.5.3.1 defines a
separate **quality-in-use** model of *five* characteristics; POOL does not use
it, and §1.1 says why. Annex E.6.5.4 gives 25012's fifteen data-quality
characteristics in two columns, inherent and system-dependent, which is the
form §2.5's reliability rows and the journal use.

Three further standards from `architecture-description.md` §2 do work in this
file, and they are not decoration:

- **42020 Annex E.6.3** names architecture *quality attributes*: Table E.1's
  list, plus the taxonomy it demands of each attribute (Measures / Factors /
  Methods, E.6.3 a/b/c). §3 maps POOL's tenets T1–T8 onto that list by name.
- **ISO/IEC 25012** supplies the data-quality characteristics for the two
  records POOL persists: the audit journal and the telemetry rows.
- **ISO/IEC/IEEE 42030** supplies the evaluation frame that §5 instantiates.

### 1.1 What POOL does not measure, and why

Saying so is part of the model. POOL measures **product quality only** — 25010's
eight characteristics, §2. It does not use the **quality-in-use** model
(E.6.5.3.1) or its five characteristics:

| Not measured | Why |
|--------------|-----|
| **Effectiveness** — accuracy and completeness with which users achieve specified goals | POOL has no users. The "user" is a peer process or an operator reading `/proc/pool/*`. Effectiveness of a *task* is not defined for a transport. |
| **Efficiency** — resources expended in relation to the accuracy and completeness of use | Same reason: no task to expend resources on. Approximated instead by *resource utilisation* and *capacity* inside performance efficiency (§2.3). |
| **Satisfaction** — freedom from doubt, discomfort, effort and extraneous properties | No survey instrument exists. The nearest proxies are the operator-facing prose in `spec/OPERATORS.md` and the four adoption tools, which is a claim, not a measure. |
| **Context coverage** | POOL is one protocol across three OSes, not a family of systems in varying contexts of use. |
| **Freedom from risk / commercial risk** | The 25010:2013 quality-in-use sub-characteristics. The licence is proprietary (`README.md`, "License"), so neither risk dimension has a measure. |

Two further honest gaps are in the *measurement apparatus* rather than the
model:

- **No 25020 measure elements are formally specified.** Each row of §2 names a
  measure and a method. 25020 Table E.4 asks for an objective, a property to
  quantify, a measurement method *and numerical rules* per element; POOL has
  three of those four. That is **G-7**.
- **No numeric quality scale.** 25010 measures are usually reported against a
  rating scale. POOL reports booleans and counts. **G-8**.

## 2. Characteristic → measure → evidence

Column meanings:

- **POOL measure** — the quantity a stakeholder would ask about.
- **How measured** — the command, scenario or file that produces the number.
- **Evidence today** — a real artefact: a file, a named scenario, a CI step, or
  a number from a recorded run. "Unmeasured" means the cell is empty by truth,
  not by omission.
- **Gap** — what would have to exist for the measure to be a measurement rather
  than a claim. Gap ids cross-reference §6.

### 2.1 Functional suitability

| Sub-characteristic | POOL measure | How measured | Evidence today | Gap |
|--------------------|--------------|--------------|----------------|-----|
| **Functional completeness** | every protocol feature in `spec/PROTOCOL.md` is implemented | `COMPLETION_PLAN.md` per-area checklist | `COMPLETION_PLAN.md` Areas 1–5, each marked ✅ DONE with its correction notes | the plan self-reports; nothing derives completeness from `spec/PROTOCOL.md` (**G-9**) |
| **Functional correctness (crypto)** | the primitives return the published values | `pool_behavioral_number --verify <64-hex> <alg>` | `attestation.yml` "Verify HMAC-SHA256 BN" / "ChaCha20-Poly1305 BN" / "HKDF-SHA256 BN" / "X25519 BN" (`:49-78`); the four digests are pinned to RFC vectors at `tests/features/behavioral_number.feature:44-60` | none — POOL's strongest row |
| **Functional correctness (KEM)** | `linux/pool_mlkem.c` matches FIPS 203 byte for byte | `make -C tests/unit check` → `test_pqc` | `tests/unit/Makefile:97-98`; diffs against PQClean's clean ml-kem-768 reference through `tests/unit/mlkem768_golden.h`, and reaches `pool_poly_tomsg()` and `pool_zetas[]` by including the core (`Makefile:78-96`) | — |
| **Functional appropriateness** | the transport carries the payload the application asked for | BDD `pool_bridge`, `pool_vault`, `pool_relay` scenarios | `bridge.feature` (4 scenarios), `vault.feature` (6), `relay.feature` (7) | no functional-suitability *criterion* is written down; the scenarios are the criterion by accident (**G-9**) |
| **Functional correctness (identity)** | Ed25519 signs and verifies against RFC 8032, including the rejections | `tests/unit/test_v2_identity` | `tests/unit/test_v2_identity.c` — 109 `CHECK` sites over keypair, sign/verify, flipped-R, flipped-S and non-canonical-S cases; vectors from `tests/vectors/hs2_vectors.h` | — |

### 2.2 Performance efficiency

| Sub-characteristic | POOL measure | How measured | Evidence today | Gap |
|--------------------|--------------|--------------|----------------|-----|
| **Time behaviour — throughput** | MB/s over one connection | `pool_test bench <peer> 9253` | `README.md` Status: **524,288,000 bytes (500.0 MB) in 172.82 s = 24.3 Mbps**, ChaCha20-Poly1305 + HMAC-SHA256, two QEMU VMs over SLiRP on a Ryzen 5 5500U | one host, one configuration, gated by nothing (**G-10**) |
| **Time behaviour — latency** | per-session RTT and jitter | `/proc/pool/telemetry` columns `RTT(us) JITTER(us)` → `pool_session_rtt_us`, `pool_session_jitter_us` | header and rows at `linux/pool_sysinfo.c:232-234` and `:244-250`; metrics table at `tools/pool_exporter.py:311-313` | the bridge's own RTT observation is prose only: `README.md` "Nagle is off" reports **45–130 ms → 4–20 ms** after `TCP_NODELAY`, direct TCP there 2–3 ms. No scenario asserts it (**G-10**) |
| **Time behaviour — capacity** | concurrent sessions | `POOL_MAX_SESSIONS` | `common/pool_proto.h:54` = **64**; one `/proc/pool/sessions` row per active session (`linux/pool_sysinfo.c:195-208`) | no scenario opens 64 sessions, so the bound is asserted, not tested |
| **Resource utilisation — CPU** | CPU cost of encrypting a byte | `perf`, not yet wired | nothing in the tree | unmeasured |
| **Resource utilisation — memory** | bounded allocation; no unbounded pool growth on Windows | every allocation non-paged | scenario `RT-K03 - Every allocation is non-paged and memory-bounded` (`tests/features/failure_modes.feature`, Category 8) | resident-set size is unmeasured |
| **Resource utilisation — stack** | canaries compiled in, and at what level | `-DPOOL_STACK_CANARY_LEVEL` published to procfs | level selected at `linux/Kbuild:41-59`; printed by `/proc/pool/integrity` at `linux/pool_sysinfo.c:363-364` | level **0** is possible and observable — good — but nothing gates on it |
| **Resource utilisation — receive buffering** | bounded per-session and per-module receive budget | credit budgets | `POOL_RX_QUEUE_MAX` 512 msgs, `POOL_RX_SESS_MAX_BYTES` 4 MiB, `POOL_RX_MEM_MAX_BYTES` 32 MiB (`linux/pool_internal.h:95-97`) | no scenario drives the ceiling |
| **Capacity — bandwidth reciprocity** | relay generosity score | `pool_relay status` | `relay.feature` (7 scenarios); failure mode RT-U05 | score drift over time is unmeasured |

### 2.3 Compatibility

| Sub-characteristic | POOL measure | How measured | Evidence today | Gap |
|--------------------|--------------|--------------|----------------|-----|
| **Co-existence** | POOL does not disturb a plain TCP peer or a host service | any-port takeover; plain TCP clients unaffected | `linux/pool_takeover.c`; `docs/linux-any-port.md`; scenarios `RT-T01`–`RT-T06` in `tests/features/failure_modes.feature` Category 9 | — |
| **Co-existence (same host)** | POOL runs beside other listeners on its own port | `POOL_LISTEN_PORT` | `common/pool_proto.h:56` = **9253**; `poolctl listen 9253` (`README.md` "Usage") | — |
| **Interoperability — wire version** | a v2 peer and a v3 peer interoperate, and a v0/v1/v99 peer does not | version byte in the header; `--pool-version 3` | `POOL_VERSION` = 4 and `POOL_VERSION_PQC` = **3** (`common/pool_proto.h:26-27`, `linux/pool.h:26-27`); pinned per session at `linux/pool_net.c:335-336`; `bridge_version.feature` (12 scenarios) | the ioctl refuses v2 (`linux/pool_main.c:93-105`) while the handshake path accepts it (`linux/pool_session.c:1750-1755`) — a real asymmetry, documented by `bridge_version.feature:54-57` |
| **Interoperability — legacy app** | an unmodified TCP app runs over POOL | LD_PRELOAD shim | `shim/pool_shim.c`; `shim.feature` (15 scenarios); `spec/MIGRATION.md` | no interoperability test against a *real* nginx or curl in CI |
| **Interoperability — protocol number** | the raw-IP transport uses an IANA experimental number | `POOL_IP_PROTO` | `common/pool_proto.h:60` = **253** | — |
| **Interoperability — three OSes** | one frame-layer source set builds on Linux, macOS and Windows | per-platform CI builds | `linux/Kbuild:5-12` VPATH-links five `../common/*.o` into the module; the same five are `ENGINE_SRCS` in `windows/Makefile:51-56` and `COMMON` in `tests/unit/Makefile:34` | — |
| **Conformance to a product standard** | does POOL conform to one? | this file is the claim | `conformance.md` | POOL claims *architecture-description* conformance, not product conformance |

### 2.4 Usability

| Sub-characteristic | POOL measure | How measured | Evidence today | Gap |
|--------------------|--------------|--------------|----------------|-----|
| **Appropriateness recognisability** | an operator can tell what POOL is from the tree | README + architecture docs | `README.md`; `docs/architecture/overview.md`, whose own heading is a "Screaming Architecture test" | qualitative |
| **Learnability** | the CLI surface is small and documented | man pages | six: `poolctl(8)`, `poold(8)`, `pool_bridge(8)`, `pool_vault(8)`, `pool_relay(8)`, `pool_test(8)` (`COMPLETION_PLAN.md` §4.5) | no time-to-first-session measurement |
| **Operability** | a third party can read the state of a node | `/proc/pool/*` | seven files, `proc_create` at `linux/pool_sysinfo.c:491-503`: `status`, `sessions`, `telemetry`, `journal`, `integrity`, `attestation`, `tpm_pcr` | — |
| **Self-descriptiveness** | the observability surface is machine-parseable | positional column tables + arity checks | `SESSION_COLUMNS` and `TELEMETRY_COLUMNS` in `tools/pool_exporter.py:311-321`, each parser carrying an arity check that names a mismatch on stderr and skips the row (`README.md`, the `/proc/pool/sessions` note) | a kernel column change mislabels rather than failing to parse (`COMPLETION_PLAN.md` §4.3 note S10) |
| **User error protection** | a bad CLI argument is rejected, not ignored | tool exit codes | `pool_relay status`'s exit code is one of the two environment-racing steps named at `.github/workflows/behavioural-tests.yml:27-34` | no negative-test suite for the CLI |
| **Usability under user assistance** | installation | `install.sh --dkms/--systemd/--all`, DKMS, MSI, launchd | `debian/`, `windows/pool.wxs`, `macos/com.pool.protocol.plist` | no install-time measurement |
| **Accessibility / UI aesthetics** | — | — | nothing | not applicable to a kernel module; declared out of scope |

### 2.5 Reliability

| Sub-characteristic | POOL measure | How measured | Evidence today | Gap |
|--------------------|--------------|--------------|----------------|-----|
| **Maturity — failure frequency** | how often the suite fails, and why | `go test -count=1 ./...` under Strict | measured split recorded in `.github/workflows/behavioural-tests.yml:19-46`: Windows **276 scenarios / 245 passed / 31 failed / 0 undefined**, 1408 steps with 59 skipped; Linux **275 scenarios / 261 passed / 14 failed / 0 undefined**, "no two failures share a cause" | the failure count moves with the host; only the undefined count is guarded |
| **Faultlessness** | the kernel logs no fault after a full run | dmesg scan at the end of CI | `tests.yml` "Check the kernel log": `grep -n -E 'Oops\|BUG:\|general protection fault\|invalid opcode\|Kernel panic\|refcount_t:' dmesg.txt` → exit 1 | this is the *only* whole-system faultlessness gate |
| **Availability** | the module unloads cleanly, so the refcount discipline holds | bounded `rmmod` retry loop | `tests.yml` "Unload pool.ko": 20 rounds × 3 s, then exit 1 if still loaded | production uptime is unmeasured |
| **Recoverability** | a failed self-test does not silently corrupt the session | `pool.integrity_compromised` | set with `pr_crit` at `linux/pool_telemetry.c:108-137`; new sessions refused at `linux/pool_session.c:142-144`; reported by `/proc/pool/integrity` (`linux/pool_sysinfo.c:344-345`) | **the flag is one-way**: nothing in the tree clears it, so recovery means a module reload, and there is no recovery-time measure (**G-11**) |
| **Recoverability (configuration)** | a bad config rolls back at a deadline | versioned config with automatic rollback | `linux/pool_config.c`; `POOL_PKT_CONFIG` 0x8 and `POOL_PKT_ROLLBACK` 0x9 (`common/pool_proto.h:77-78`) | no scenario for a rollback that actually fires |
| **Faultlessness (RNG)** | statistically impossible output is refused | Repetition Count Test + Adaptive Proportion Test | `linux/pool_crypto.c:646-648`: RCT cutoff **32** consecutive identical bytes, APT window **512** bytes with cutoff **128** of the window's first value; failure returns `-EIO` and sets `integrity_compromised` (`:692-698`) | — |
| **Reliability of the journal** | a rewritten or unhashed journal says so | Merkle chain + a named DEGRADED sentinel | `linux/pool_journal.c` (`POOL_JOURNAL_MAX` **1024** entries at `:22`); head published each integrity round at `linux/pool_telemetry.c:145-158`, with `DEGRADED` printed beside it (MISC-01) | cross-node replication of the head is partial (RT-A04) |
| **Faultlessness (Windows)** | the driver's allocation and IRP discipline holds | named scenarios | `RT-K01`, `RT-K03`, `RT-K04` (`tests/features/failure_modes.feature`, Category 8) | — |

### 2.6 Security

| Sub-characteristic | POOL measure | How measured | Evidence today | Gap |
|--------------------|--------------|--------------|----------------|-----|
| **Confidentiality** | no plaintext path exists | the suite has no plaintext mode | `POOL_POLICY_AEAD_ALG "ChaCha20-Poly1305"`, `POOL_POLICY_KEX_ALG "X25519"` (`common/pool_crypto_policy.h:38-39`); `README.md` "Always-on encryption" | — |
| **Integrity** | every packet authenticated, compared in constant time | `POOL_POLICY_AUTH_ALG "HMAC-SHA256"`; `POOL_POLICY_CONSTANT_TIME_AUTH 1` | `common/pool_crypto_policy.h:40,69`; scenario `RT-C02 - HMAC verification must use constant-time comparison` | — |
| **Authenticity** | mutual authentication on every session | X25519 ECDH + Ed25519 identity signatures | `common/pool_crypto_policy.h:38,45`; `common/pool_ed25519.c` is the one signature implementation | — |
| **Non-repudiation** | a signed key event log | Ed25519 signs KEL entries and handshake certificates, "and nothing else" | `common/pool_crypto_policy.h:42-45` (comment); `common/pool_ident.c` | the policy names it; no scenario asserts *which* messages are signed |
| **Accountability** | an append-only, externally committed audit trail | SHA-256-chained journal, head published to syslog | `linux/pool_journal.c`; published at `linux/pool_telemetry.c:145-158`, so a rewritten journal no longer matches the published head | peer head replication partial (RT-A04) |
| **Accountability of failure** | a compromised module says so | `Integrity status: OK\|COMPROMISED`, `Checks performed`, `RNG health failures` | `linux/pool_sysinfo.c:344-353` and `:401-402` | — |
| **Confidentiality against replay** | a duplicate inside the window is rejected | 64-sequence bitmap window | `POOL_REPLAY_WINDOW 64` (`linux/pool_internal.h:115`), the struct at `:117-121`, enforced at `linux/pool_net.c:282-303`; scenario `RT-S02 - Anti-replay window must enforce sequence ordering`; semantics asserted by `tests/unit/test_replay.c` | three live windows on Windows are selected by HMAC key (RT-K05) |
| **Resistance to a hostile host** | the code itself is re-verified at runtime | periodic self-test + spot-check + `.text` CRC32 | `linux/pool_telemetry.c:104-137`; bodies at `linux/pool_crypto.c:306-327` | period is an unnamed literal `heartbeat_count % 12` (**G-12**) |
| **Supply-chain integrity** | the dependency set is enumerable | CycloneDX 1.5 SBOM | `scripts/generate-sbom.py:3,119,742-743`; `--out` required; platforms `linux`/`windows`/`macos`/`mingw-libs` | — |
| **Build hardening** | stack canaries and format checking are on | `ccflags-y` in Kbuild; `CFLAGS` in the tools Makefile | `linux/Kbuild:34,50-59`; `linux/Makefile:15` (`-Wall -Wextra -O2 -fstack-protector-strong -Wformat -Wformat-security -D_FORTIFY_SOURCE=2`); `debian/rules:4` `hardening=+all` | the *assertion* is a substring check over the two build files, not compiler introspection (`tests/steps/runtime_integrity_steps.go:597-602`, scenario `P0-3` at `tests/features/runtime_integrity.feature:342-347`). The *observable* claim is `POOL_STACK_CANARY_LEVEL` → `/proc/pool/integrity` |
| **Fail-hard, no substitution** | an unavailable primitive fails the load | `POOL_POLICY_NO_NEGOTIATION 1`, `POOL_POLICY_FAIL_HARD 1` | `common/pool_crypto_policy.h:55,62`; `pool.ko` returns `-ENOENT` when `crypto_alloc_kpp("curve25519")` cannot resolve (`.github/workflows/behavioural-tests.yml:200-210`) | — |

### 2.7 Maintainability

| Sub-characteristic | POOL measure | How measured | Evidence today | Gap |
|--------------------|--------------|--------------|----------------|-----|
| **Modularity** | every tracked `.c`/`.h` resolves to exactly one of five layers | `scripts/check-architecture.sh` | exit **0** clean / **1** drift / **2** misconfiguration (`scripts/check-architecture.sh:16`, `:270,278,282`); `RANK` at `:49`, `MAPPING` at `:58`, `PORTS` at `:105`, `PUBLIC_CONTRACT` at `:120` | guards `#include` structure only, not dynamic dispatch (`spec/RUNTIME_INTEGRITY.md` §2.5 "Gap") |
| **Modularity — one crypto path** | no second implementation of a primitive | declared DI ports in `model.toml` `[ports]` | six ports: `pool_platform.h`, `pool_crypto_policy.h`, `pool_state.h`, `pool_proto.h`, `pool_ident.h`, `pool_hs2.h` (`docs/architecture/model.toml:96-110`); tie-checked both directions by CR-2 | — |
| **Reusability** | one frame-layer source set serves every platform | `common/` compiled *into* consumers via VPATH | `linux/Kbuild:5-12`; `windows/Makefile:51-56`; `tests/unit/Makefile:34` | — |
| **Analysability** | a reader can find the layering as data | typed model, machine-readable | `docs/architecture/model.toml`, `schema = "pool.architecture.v1"` (`:18`), five ranked layers (`:22-27`) | — |
| **Analysability — component index** | every box has an id and a file | C1–C48 component table | `docs/architecture/protocol-architecture.md` (+ HTML edition) | — |
| **Analysability — self-documented false greens** | the repo names its own vacuous-pass modes | comments that state the failure mode they fixed | `scripts/check-architecture.sh:23-27` ("a linter resolving no includes at all also produced" 0 drifts); `tests/unit/Makefile:139-146`; `.github/workflows/behavioural-tests.yml:259-266` | — |
| **Modifiability** | a layer change cannot land in one source and not the other | CR-2 tie-breaker | `scripts/check-model-consistency.sh:22` (exit 0/1), four bidirectional checks documented at `:10-20`, verdict at `:175-183` | all four checks are set-membership, so a *duplicate* entry is invisible to it (**G-1**) |
| **Modifiability — build flags** | the house flag set is one string, copied not generated | identical `-Wall -Wextra -O2 -fstack-protector-strong -Wformat -Wformat-security` in five Makefiles | `linux/Makefile:15`, `bridge/Makefile:6-10`, `relay/Makefile:6-10`, `vault/Makefile:6-10`, `macos/Makefile:16-25` | the string is duplicated five times, so a change is five edits |
| **Testability** | behaviour is asserted on built binaries | BDD + C unit tests | **14** feature files / **261** `Scenario:` lines / **0** Scenario Outlines / **938** registered step definitions; **six** C unit binaries built and run by `make -C tests/unit check` (`tests/unit/Makefile:151-158`) | no line-coverage number (**G-13**) |
| **Testability — anti-vacuity** | the suite cannot pass by asserting nothing | godog `Strict` | `tests/steps/godog_test.go:24`; `tests/Makefile:9-14` records the pre-Strict baseline: **255 scenarios / 1310 steps, every one undefined, EXIT=0** | — |
| **Testability — kernel code off-kernel** | module TUs compile where there is no kernel header set | `kstub.h` syntax gate | `tests/unit/Makefile:167-173` (`kstub-syntax`), over 16 `linux/*.c` TUs; its own CI step because it is deliberately outside `check` (`:139-166`) | `linux/poolctl.c`, `pool_test.c`, `poold.c` are excluded from even the syntax gate (`:158-165`) |
| **Testability — static internals** | a `static` function is reached by name | the test INCLUDEs the core instead of copying it | `tests/unit/Makefile:94-101` (`test_pqc`), `:113-114` (`test_tko_verdict`) | — |
| **Testability — three of the six unit tests are also BDD steps** | a scenario fails when a C test fails | the Go suite compiles and runs them | `tests/steps/mlkem_unit_steps.go:85-119`; `tests/steps/failure_mode_steps.go:1893-1961` (RT-T01) and `:3148-3193` (RT-K02, which also asserts the test *includes* the header rather than a copy) | — |
| **Compliance — failure-mode ids cited by the code** | an id in the spec is cited by the file it names | grep-able ids | `windows/driver/pool_km_wfp.c:74,758,817` cites RT-K02; `tests/steps/phase1_steps.go:906` cites RT-K05 (`spec/RUNTIME_INTEGRITY.md` §2.6 provenance note) | nine `RT-K*` ids remain *provisional* pending reviewer ratification |

### 2.8 Portability and flexibility

| Sub-characteristic | POOL measure | How measured | Evidence today | Gap |
|--------------------|--------------|--------------|----------------|-----|
| **Adaptability** | one source tree builds on three OSes | per-platform builds in CI | `kernel-build.yml` ("Build kernel module", `make -C linux`, `modinfo linux/pool.ko`); `macos-build.yml` ("Build POOL for macOS", `runs-on: macos-latest`); `windows-build.yml` ("Cross-compile POOL service and Windows C tools", MinGW) plus a native `windows-latest` job that runs the `.exe`s and builds the MSI | — |
| **Adaptability — platform isolation** | no platform leaks into the frame layer | the layering linter | `linux/pool_internal.h` and `linux/pool_mlkem.h` are `framework` (`docs/architecture/model.toml:68,72`); `common/pool_*.h` are `frame` | — |
| **Adaptability — kernel-mode portability** | the ML-KEM core has no crypto API, allocator or RNG | a pure FIPS 203 core | `linux/pool_mlkem.c` links into the module, the Windows engine and `test_pqc`; `windows/Makefile:46-48` states "both engines run the same arithmetic and the same test vectors" | — |
| **Scalability** | bounded, tunable session count | `POOL_MAX_SESSIONS` | `common/pool_proto.h:54` = 64; `POOL_MAX_CHANNELS` = **256** (`:55`); `POOL_HS_MAX_INFLIGHT` = **64** (`linux/pool_internal.h:241`) | exactly **one** `module_param` exists in the tree — `takeover` (`linux/pool_takeover.c:63`). Every bound is compile-time, or re-settable only by the *peer's* CONFIG packet within bounds at `linux/pool_config.c:69-77` (**G-15**) |
| **Scalability — peer discovery** | a LAN mesh grows by multicast | discovery daemon | `linux/pool_discover.c:36-40`: interval **30 s**, peer timeout **120 s**, `POOL_MAX_PEERS` **256** | no scale measurement past a handful of nodes |
| **Installability** | four installer technologies, one version source | DKMS/deb, launchd `.pkg`, WiX MSI, portable tar/ZIP | `PACKAGE_VERSION` in `linux/packaging/dkms.conf`, read by `macos-build.yml` and `windows-build.yml` so all four carry the same number | — |
| **Replaceability** | a platform adapter can be swapped without touching frame code | DI ports | the six `[ports]` entries; ADR-0005 | — |
| **Replaceability (crypto)** | a new primitive is one adapter | the policy header declares no functions | `common/pool_crypto_policy.h:11-18` — "declares NO functions and defines NO runtime behavior" | the fixed suite means a new primitive is a version bump, not a drop-in (ADR-0001) |

## 3. Architecture quality attributes (42020 Annex E.6.3)

42020 E.6.3 defines an architecture quality attribute as "the extent to which
the architecture can deliver value to its stakeholders", a function of process
outcomes, stakeholder impact, concern satisfaction and capability. Unlike ATAM's
quality attributes, it is an attribute **of the architecture itself** rather
than of the entity. It then demands a taxonomy per attribute: **Measures**,
**Factors**, **Methods** (E.6.3 a/b/c). Table E.1 of the same annex names the
candidate attributes. This section uses that list and that taxonomy, and maps
POOL's eight design tenets (`spec/RUNTIME_INTEGRITY.md` §3, lines 1101–1358)
onto it.

| Attribute (Table E.1) | Optimised for? | Measure | Factor | Method | Tenet |
|-----------------------|----------------|---------|--------|--------|-------|
| **Verifiable** | **Yes — first** | fraction of failure modes with a named scenario | "verify what code *does*, not what code *is*" | BDD over built binaries; Behavioral Number digests | **T2** (`spec/RUNTIME_INTEGRITY.md:1132`) |
| **Traceable** | **Yes** | every tenet and failure mode in exactly one row | the coverage rule in `traceability.md` | `traceability.md` (CR-3) | **T2** |
| **Durability** — "stand up robustly and remain in good condition" | **Yes** | `Integrity status: OK\|COMPROMISED`; RNG health failures; checks performed | the attacker may overlay code *after* `insmod` | periodic self-test, spot-check, `.text` CRC32 | **T1** (`:1107`) |
| **Robust** — "strong and not vulnerable to changes" | **Yes** | a changed binary is detected, not tolerated | a root of trust in a separate physical domain | software PCR extended on every journal entry, spot-check pass and session establishment | **T3** (`:1165`) |
| **Cohesion / Conceptual integrity** | **Yes** | one crypto path, one signature implementation | Clean Architecture's Dependency Rule | declared DI ports; `model.toml` `[edges]` | RT-X01 mitigation, **T6** |
| **Modularity** — separation of concerns | **Yes** | the layer rank of every tracked source file | the five-layer typed model | `scripts/check-architecture.sh` | RT-X01 |
| **Hierarchy** — levels of abstraction | **Yes** | five ordered ranks, `interface(0)` … `frame(4)` | `model.toml [layers]` | the linter's `RANK` table | RT-X01 |
| **Commonality** — sharing in preplanned ways | **Yes** | one `common/` source set linked into every platform | VPATH build of `common/*.o` | `linux/Kbuild:5-12` | — |
| **Coherence** — "being logical and consistent" | **Yes** | zero divergence between `model.toml` and the linter | the duplicated-table hazard | `scripts/check-model-consistency.sh` | CR-2 |
| **Flexibility** — "adapt to changing conditions" | **Partly** | three OSes, four installer technologies | the platform abstraction header | per-platform adapters behind DI ports | — |
| **Feasible** — "should be able to implement" | **Yes, continuously** | the tree builds on every push | no negotiation, fail-hard | CI builds all five artefacts | ADR-0001 |
| **Completeness** — "ability to form a whole" | **Partly** | every spec feature implemented | the completion plan | `COMPLETION_PLAN.md` | — |
| **Variability** — "expandable in preplanned ways" | **Weakly** | a new primitive is an adapter swap | the fixed suite with no negotiation | `POOL_POLICY_*` constants | ADR-0001 constrains it |
| **Subsetability** | **No** | — | — | — | — |
| **Elegance / Beauty** | **Declared out of scope** | — | — | — | Table E.1 admits subjective attributes; POOL has no instrument for them (**G-8**) |

Two observations the table is built to expose:

1. **Every tenet is an architecture-quality-attribute claim, not a code
   habit.** T1 → Durability, T2 → Verifiable + Traceable, T3 → Robust,
   T4 → Robust (replicated execution), T5 → Verifiable, T6 → Cohesion,
   T7 → Traceable, T8 → Durability. The tenets are POOL's **Factors** column
   for E.6.3; §2 is its **Measures** column. The Traceable half of that
   pairing is now linted rather than reviewed — `scripts/check-traceability.sh`
   closes G-3 for `RT-` rows — but T1–T8 are keyed `T#`, so the gate reads no
   id from them and tenet coverage is still a review claim. That is why
   `architecture-description.md` §5 files `spec/RUNTIME_INTEGRITY.md` §3 under
   42010's *rationale* element: the tenets are the reason the architecture is
   shaped as it is.
2. **The attributes POOL optimises for are all epistemic** — verifiable,
   traceable, durable, robust, coherent — because the threat model is a
   modified binary that still passes its load-time checks. Everything else sits
   downhill: performance efficiency is measured once (`README.md`, one host,
   24.3 Mbps) and no attribute of it is gated in CI.

## 4. Measurable targets

Numbers POOL commits to, records, or asserts. **Measured** means something in
the tree produces the value; **asserted** means the value is written down and
nothing produces it.

| Quantity | Value | Defined at | Measured / asserted |
|----------|-------|------------|---------------------|
| Throughput | **24.3 Mbps** (500.0 MB in 172.82 s) | `README.md` Status + "500 MB benchmark" | **measured once**, one host, gated by nothing |
| Bridge round trip after `TCP_NODELAY` | **4–20 ms** (from 45–130 ms; direct TCP there 2–3 ms) | `README.md` "Nagle is off" | **asserted** — prose, no scenario |
| Header size | **80 bytes** | `common/pool_proto.h:47` (`POOL_HEADER_SIZE`); `spec/PROTOCOL.md:54` | constant |
| Max payload | **65535 bytes** | `common/pool_proto.h:48`; wire check `linux/pool_net.c:344-345` | constant; one scenario sends exactly 65535 bytes (`tests.yml`, "Sending data at exactly 65535 bytes succeeds") |
| Default / minimum MTU | **1400 / 512 bytes** | `common/pool_proto.h:49-50` | constants; discovery binary-searches the range (`linux/pool_mtu.c:8-9`) |
| PMTUD probe timeout / re-probe / converge margin | **2 s / 60 s / 16 bytes** | `linux/pool_mtu.c:22-24` | named constants |
| Effective data MTU | `mtu − 96` (80 header + 16 tag) | `linux/pool_data.c:21,25-31` | derived at runtime |
| Heartbeat period | **5 s** | `common/pool_proto.h:51` (`POOL_HEARTBEAT_SEC`), slept at `linux/pool_telemetry.c:247` | constant; peer-settable 1–3600 s via CONFIG (`linux/pool_config.c:71-72`) |
| Runtime self-test period | **every 12 beats ≈ 60 s** | `linux/pool_telemetry.c:105-108` | **magic number** — the comment says "≈ 60 s" and no constant names it (**G-12**) |
| Rekey — packet threshold | **2²⁸ = 268,435,456 packets** | `common/pool_proto.h:52`, `linux/pool.h:73`; trigger at `linux/pool_telemetry.c:227-230` | constant. `spec/PROTOCOL.md:240` says **2³²** — the spec is the wrong one, and the counter is `uint32_t` (`linux/pool_internal.h:73`), so 2³² is unreachable |
| Rekey — time threshold | **3600 s** | `common/pool_proto.h:53`, checked at `linux/pool_telemetry.c:228` | constant; peer-settable 1–86400 s |
| Anti-replay window | **64 sequences** | `linux/pool_internal.h:115`; used at `linux/pool_net.c:289,303` | constant; asserted on its *semantics* by `tests/unit/test_replay.c`, not on a source substring |
| Handshake replay cache | **1024 slots / 90 s** | `linux/pool_internal.h:239-240` | constant; fails closed when full (RT-K06) |
| Max sessions | **64** | `common/pool_proto.h:54` | constant, **not** a module parameter |
| Max channels | **256** | `common/pool_proto.h:55` | constant |
| Fragment reassembly capacity | **16** concurrent | `struct pool_frag_buf frags[16]`, `linux/pool_internal.h:192` | `POOL_MAX_FRAGS` = **256** (`common/pool_proto.h:58`) is defined and **never read** — the real capacity is 16 (**G-17**) |
| Fragment timeout | **5000 ms** | `common/pool_proto.h:59` (`POOL_FRAG_TIMEOUT_MS`) | constant |
| PoW puzzle difficulty | **16** leading zero bits (minimum; spec 13.8 / P11) | `common/pool_proto.h:57`; CONFIG bounds 16–32 at `linux/pool_config.c:69-70` | constant floor |
| Handshake deadlines | total **30 s**, INIT wait **10 s**, response **30 s**, max packets **24**, in-flight **64** | `linux/pool_internal.h:241-246`; `linux/pool_net.c:27-28` | constants |
| Takeover sniff bound | **250 ms** | `linux/pool_takeover.c:83` (`POOL_TKO_SNIFF_MS`) | constant; pinned by `test_tko_verdict` |
| Listen port / raw IP protocol | **9253 / 253** | `common/pool_proto.h:56,60` | constants |
| Protocol version | **4**; PQC variant **3**; inner HS2 version **2** | `common/pool_proto.h:26-27`, `linux/pool.h:26-27`, `common/pool_hs2.h:52` | constants; no negotiation (ADR-0001). `MODULE_VERSION("1.0")` at `linux/pool_main.c:24` is `modinfo` metadata, not a protocol version (**G-17**) |
| ML-KEM-768 sizes | pk **1184**, sk **2400**, ct **1088**, ss **32** bytes | `common/pool_proto.h:38-41` | constants; pinned byte for byte against PQClean by `tests/unit/test_pqc.c` |
| Key / nonce / tag / HMAC sizes | **32 / 12 / 16 / 32** bytes | `common/pool_proto.h:28,42-44` | constants |
| RNG Repetition Count cutoff | **32** consecutive identical bytes | `linux/pool_crypto.c:646` | failure returns `-EIO` (`:692-698`) |
| RNG Adaptive Proportion window / cutoff | **512** bytes / **128** occurrences | `linux/pool_crypto.c:647-648` | constants |
| Journal depth | **1024** entries | `linux/pool_journal.c:22` | constant |
| Stack-canary level | **2** = `-fstack-protector-strong`, **1** = `-fstack-protector`, **0** = none | `linux/Kbuild:41-43,50-59` | **measured at runtime** — printed under `Stack canary level` by `/proc/pool/integrity` (`linux/pool_sysinfo.c:363-364`) |
| BDD scenarios | **261** `Scenario:` lines across **14** feature files, **0** outlines | counted over `tests/features/*.feature` | **measured** — one command reproduces it. The **276** and **275** in `behavioural-tests.yml:23,34` are godog *pickle* counts under a platform tag filter, and the file says so at `:27-31` |
| BDD step definitions | **938** registered `ctx.Step(` sites | counted over `tests/steps/*.go` | **measured** |
| BDD undefined steps | **0** | `.github/workflows/behavioural-tests.yml:41-46`; `tests/Makefile:9-14` | **measured**, and the one number the suite guards |
| Behavioural Numbers | four, each **64 lowercase hex characters** | `spec/BEHAVIORAL_NUMBERS.md` §3; digests at `tests/features/behavioral_number.feature:49,55,61,67` | **measured** in CI (`attestation.yml`) *and* in-kernel by `pool_crypto_bn_digest_check()`, so CI and the module gate on identical constants |
| C unit-test binaries | **6** | `tests/unit/Makefile:151-158` (`check`) | **measured** — all six run in `tests.yml` ("Unit tests") and `behavioural-tests.yml` ("C unit tests") |
| C unit-test assertion sites | **241** `CHECK(` sites (109 identity, 68 replay, 54 credit, 27 pqc + the two table-driven tests' cases) | counted over `tests/unit/*.c` | **measured**. Note `test_credit`'s 105,195 is a *runtime* count from a 256-channel simulation (`tests/unit/test_credit.c:268`), a different quantity — do not quote it beside 27 without saying which is which |
| Linter exit codes | `check-architecture.sh`: **0** clean / **1** drift / **2** misconfiguration | `scripts/check-architecture.sh:16`, `:270,278,282` | enforced by `kernel-build.yml` "Architecture layering check" |
| Model-consistency exit codes | **0** consistent / **1** divergence | `scripts/check-model-consistency.sh:22`, `:175-183` | enforced by `kernel-build.yml` "Model consistency check" |
| Traceability exit codes | **0** correspondence / **1** a drift between matrix, features and spec / **2** nothing parsed | `scripts/check-traceability.sh:37,39,117,122` | enforced by `kernel-build.yml` "Traceability correspondence check" and by `make trace` (`Makefile:57-58`), which is part of `make check` (`:40`) |
| CR-3 coverage | **39** scenario citations / **36** matrix rows / **36** spec `RT-` ids / **14** feature files / **261** scenario titles | `bash scripts/check-traceability.sh` over this tree | **measured**, and printed by the gate so a matcher that stops matching goes red rather than green |
| Layer ranks | `interface=0 container=1 component=2 framework=3 frame=4` | `docs/architecture/model.toml:22-27`; `scripts/check-architecture.sh:49-51` | tie-checked both directions |
| Declared DI ports | **6** | `docs/architecture/model.toml:96-110` | tie-checked by CR-2 |
| Documented failure modes | **36** RT- rows in the mitigation matrix (RT-C/S/A/U/X + 9 RT-K + 6 RT-T) | `spec/RUNTIME_INTEGRITY.md` §4, lines 1364–1399; the matrix at `docs/architecture/traceability.md` | **measured** — `bash scripts/check-traceability.sh` prints *"39 scenario citation(s) across 36 traceability row(s); 36 RT id(s) in spec/RUNTIME_INTEGRITY.md; 14 feature file(s); 0 drift(s)"*, and each count reproduces with one grep. `make trace` runs it (`Makefile:40,56-58`) and `kernel-build.yml` runs it as a named step (gap **G-3**, closed) |

## 5. Quality gates in CI

Seven workflows live in `.github/workflows/`. Each gate below is a step whose
non-zero exit fails its job. Where a step is deliberately *not* a gate, that is
said.

| Workflow | Gate | Command | Fails when |
|----------|------|---------|------------|
| `kernel-build.yml` | **Architecture layering (CR-1)** — "Architecture layering check" | `bash scripts/check-architecture.sh` | exit 1 on an outward or layer-skipping include; **exit 2** when a source has no layer entry, an include resolves to no file, or a target has no layer — so "0 drifts" cannot hide a linter that resolved nothing. Runs *before* the builds so a violation fails fast |
| `kernel-build.yml` | **Model ↔ linter tie-break (CR-2)** — "Model consistency check" | `bash scripts/check-model-consistency.sh` | exit 1 when `model.toml`'s `[mapping]`/`[ports]`/`[layers]` and the linter's `MAPPING`/`PORTS`/`RANK` disagree **in either direction**. Runs *after* the linter, so an already-drifting tree fails on the drift first, with the more actionable message |
| `kernel-build.yml` | **Traceability correspondence (CR-3)** — "Traceability correspondence check (scripts/check-traceability.sh)" | `bash scripts/check-traceability.sh` | exit 1 when a `traceability.md` row cites a `Scenario:` title no feature file carries, when a row cites an `RT-` id other than the one it is labelled with, or when the spec names an `RT-` id the matrix never cites. **Exit 2** when an input is missing or unreadable — a failure, not a warning, so a truncated matrix cannot pass for having no rows. Prints the counts it reached its verdict from, in the voice `check-architecture.sh` established, so a matcher that silently stops matching goes red rather than green. A named step in `kernel-build.yml`, and `make trace` on the host; it runs *after* the two model gates, so an already-drifting tree fails on the drift with the most actionable message. Both `paths:` filters carry the script and `tests/features/**`, so an edit to a scenario title re-runs the gate that reads it. The residue is `conformance.md` **D-1**: nothing compares a row's failure mode with the steps under the scenario it names |
| `kernel-build.yml` | Builds — "Build kernel module" / "Verify pool.ko" | `make -C linux`; `test -f linux/pool.ko && modinfo linux/pool.ko`; `make -C bridge/shim/relay/vault` | any compile error; a missing or uninfoable `pool.ko` |
| `tests.yml` | **C unit tests** — "Unit tests" | `make -C tests/unit check` | any of the six binaries exits non-zero. `-Werror` is on for all six |
| `tests.yml` | **Kernel syntax gate** — "Kernel source syntax gate (kstub)" | `make -f Makefile kstub-syntax` | a module TU fails to parse against `tests/unit/kstub.h`. Deliberately **not** in `make check` and **not** `-Werror` (`tests/unit/Makefile:139-166`) |
| `tests.yml` | **BDD, eight groups** — one `@kernel` step plus seven per-feature-group steps | `./pool-bdd.test -test.v` under `GODOG_TAGS` / `GODOG_PATHS` | a failing scenario, or an undefined/pending step (godog `Strict`) |
| `tests.yml` | **Feature-file coverage** — "Every feature file is covered by a BDD step" | a shell loop over `tests.yml` itself | a `features/*.feature` named by no `GODOG_PATHS` line *and* carrying no `@kernel` tag — a new feature file cannot slip in unrun. Today `kernel_module.feature` qualifies by the second route |
| `tests.yml` | **Unload** — "Unload pool.ko" | bounded `rmmod` loop, 20 × 3 s, then `sleep 35` for stray kernel threads | `pool.ko` still loaded after 60 s of retrying |
| `tests.yml` | **Kernel fault scan** — "Check the kernel log" | `grep -E 'Oops\|BUG:\|general protection fault\|invalid opcode\|Kernel panic\|refcount_t:'` over `dmesg.txt` | any match — the whole-system faultlessness gate |
| `behavioural-tests.yml` | **`go vet`, native** | `go vet ./...` in `tests/` | any vet diagnostic |
| `behavioural-tests.yml` | **`go vet`, cross-compiled** | `GOOS=windows go vet ./...` | a one-sided `*_linux.go` / `*_windows.go` edit that breaks the other platform's compile. Both vet steps were held back by `continue-on-error` while the pair was asymmetric and are gates again |
| `behavioural-tests.yml` | **BDD suite** — "go test (the BDD suite)" | `go test -count=1 ./...` under `timeout-minutes: 25` | a failing scenario, or the undefined count returning to non-zero. The 25-minute bound exists because one run sat in this step for over two hours against a 4 m 32 s result on sibling commits |
| `behavioural-tests.yml` | **C unit tests** | `make -f Makefile check` | as above. This step exists because the step "used to hand-list four of them, so `test_wfp_ports` and `test_tko_verdict` ran in `tests.yml` and nowhere else" |
| `behavioural-tests.yml` | **Kernel syntax gate** | `make -f Makefile kstub-syntax` | as above |
| `attestation.yml` | **Behavioural Numbers** — four "Verify … BN" steps | `./pool_behavioral_number --verify <64-hex> {hmac,aead,hkdf,ecdh}` | a digest mismatch |
| `attestation.yml` | Go module checksums | `go mod download && go mod verify` against `sum.golang.org` | a checksum mismatch |
| `macos-build.yml` | macOS build + binaries | `make -C macos OPENSSL_PREFIX=…`; `test -f macos/poold_darwin`, `file`, three tool binaries | a compile error or a missing binary |
| `windows-build.yml` | MinGW cross-build | `make -C windows CC=x86_64-w64-mingw32-gcc`, then `test -s` on seven `.exe` | a compile error or an empty artefact |
| `windows-build.yml` | Native Windows job | runs the `.exe`s, builds and test-signs `pool.sys`, builds the WiX MSI, runs `install.ps1` | a failed run, a failed sign, or a failed install |
| `debian-package.yml` | DKMS `.deb` build | `dpkg-buildpackage` with `hardening=+all` | a failed build |

Steps that are deliberately **not** gates, and why:

- `behavioural-tests.yml` "Build userspace tools the BDD suite drives" —
  `make -C "$d" || echo "::warning::…"`, because `pool_relay` and `pool_vault`
  need libssl and one has failed to link on a runner. A tool that fails to
  build costs its own scenarios, not the job.
- `behavioural-tests.yml` "Step coverage report" — `make coverage` under
  `if: always()`. It is a *report* naming which feature is missing a step;
  `Strict` above is the assertion. `tests/Makefile:65-70`.
- `tests.yml` "BDD - platform-gated features" — on the Linux runner the tag
  filter empties both platform features, so godog reports "No scenarios" and
  passes. Its real assertion is the coverage step below it.
- `linux/Makefile:61-62` — `stamp` runs with a leading `-`, so a tree without
  `sha256sum` yields `pin=ABSENT` rather than failing.

**Gates that do not exist.** No workflow runs a coverage collector, a
sanitizer, or a C static analyser: `gcov`, `lcov`, `-fsanitize`, `cppcheck`,
`clang-tidy`, `clang-analyzer`, `sparse` and `valgrind` appear in no Makefile,
no `Kbuild` and no workflow. The only "coverage" in the repository is *step*
coverage of the BDD suite, which is a report about the tests, not about the
code (**G-13**, **G-14**). Also absent: shell linting of the 589 lines of bash
in `scripts/` that *are* the three architecture gates (284 + 182 + 123, `wc -l`),
and linting of the seven workflow files.

## 6. Known quality gaps

G-1…G-6 are the gaps in `architecture-description.md` §8, repeated here in
substance so the two tables never disagree. Where they disagree on a
disposition, the row below is the one measured against this tree and §8 is the
one to bring into line — that is a standing tie-break, not a live dispute: over
this tree the two agree on all six, G-1 half closed, G-2, G-3 and G-6 closed,
G-4 and G-5 open. The clause column names a verified 42020 clause where one
exists; 42010's clause numbers are not on disk, so an unverified 42010 number is
not the citation this table wants. G-7 onwards are new and are quality-model
gaps rather than 42010 gaps.

| Gap | Characteristic / attribute | Description | Disposition |
|-----|----------------------------|-------------|-------------|
| **G-1** | (42020 10.4.4, correspondence) | `model.toml` was not valid TOML — duplicate keys, one duplicated comment block | **half closed.** The *file* is fixed: `docs/architecture/model.toml` is 110 lines, `common/pool_state.c` appears once (`:33`) and `common/pool_crypto_policy.h` once per section (`:35` in `[mapping]`, `:102` in `[ports]` — different sections, not a duplicate key), the four-line comment block is no longer pasted twice, and `bash scripts/check-model-consistency.sh` exits 0. The *enforcement* is still missing: the script contains **no TOML parse at all** — `toml_section()` at `:43-45` is its only reader of the file and is a sed range scanner, as the script's own header says at `:5-6` ("no Python and no TOML parser") — so a duplicate key is invisible to all four of CR-2's checks. CR-4 as described in `architecture-description.md` §4 is stated, not implemented; `conformance.md` **D-2** records the residue |
| **G-2** | (42020 8.4.3 f, stakeholders and concerns) | no stakeholder or concern register existed | closed by `stakeholders.md` §1–§2 |
| **G-3** | (42020 9.4.8) | CR-3, tenet → scenario coverage, is reviewed by hand, not linted | **closed** by `scripts/check-traceability.sh`, which checks that every back-ticked scenario title a matrix row cites begins a real `Scenario:` line in `tests/features/*.feature`, that every `RT-` id a row cites is the id the row is labelled with, and that every `RT-` id `spec/RUNTIME_INTEGRITY.md` names appears in a row; it prints the counts it reached those from and exits 0/1/2. Over this tree: *39 scenario citations across 36 `RT-` rows; 36 `RT-` ids in the spec; 14 feature files; 0 drifts*. So §4's "36 failure modes" is now **measured**, not asserted. **Residue, and the narrower reason this is closed rather than absent:** rule 2 only reads ids labelled `RT-…`, so a `T1`–`T8` tenet row or a `P0-*`/`P3-*` implementation row citing a second id is not a failure; a row citing the *wrong* real scenario still passes; and the tenet rows are keyed `T1`–`T8`, so the spec→matrix direction covers failure modes only |
| **G-4** | (42020 10.4.4, model kinds) | one model kind only; `common/pool_state.c`'s state machine is not modelled | **open** — `docs/architecture/model.toml` declares exactly one schema, `pool.architecture.v1` (`model.toml:18`), and `grep -n statemachine docs/architecture/model.toml` matches nothing on this tree, so `pool.statemachine.v1` is an artifact owed rather than a gap closed on paper. A state-table model would make **RT-S05** lintable, and RT-S05 is the one failure mode whose correspondence rule CR-3 cannot check from the spec side (see `conformance.md` **D-3**) |
| **G-5** | (42020 6.4.5) | the duplicate-entry case in the "update both tables" rule | **open**, and `architecture-description.md` §8's G-5 row says the same. All four of CR-2's checks are set-membership over extracted paths, so a duplicate on either side of the tie-break stays invisible: the two duplicates have been removed from the tree by hand, which is the fix and not the enforcement. CR-4's own text at `architecture-description.md` §4 concedes the reason — the script "greps the file, and does not parse it" |
| **G-6** | (42030 5.3) | no single place named the evaluator, criteria and method | closed by `architecture-description.md` §6 |
| **G-7** | measurement model | no ISO/IEC 25020 measure element is formally specified: §2's rows name a measure and a method but no numerical rule or scale | open — write measure elements for the handful of measures an operator actually reads |
| **G-8** | measurement model | no numeric quality scale; every verdict is a boolean or a count, so "regression" has no threshold | open — set thresholds for the four BN digests, the undefined-step count and the two linter exit codes first |
| **G-9** | functional suitability | no written completeness criterion: `COMPLETION_PLAN.md` self-reports ✅ per area and nothing derives it from `spec/PROTOCOL.md` | open |
| **G-10** | performance efficiency | the throughput and RTT numbers are recorded from one host in one run and gated by nothing | open — a benchmark step with a floor, or an explicit "recorded, not gated" mark in `README.md` |
| **G-11** | reliability, recoverability | `pool.integrity_compromised` is set and never cleared, so recovery means a module reload; no recovery-time measure | open — either a re-check path that clears it, or a documented "compromise is terminal" |
| **G-12** | maintainability | the runtime self-test period is the literal `heartbeat_count % 12`, with "≈ 60 s" in a comment and in three documents | open — name it `POOL_INTEGRITY_CHECK_BEATS` beside `POOL_HEARTBEAT_SEC` |
| **G-13** | testability | no line-coverage number exists for `common/` or for the BDD suite's exercise of `linux/` | open — `make coverage` reports *step* coverage per feature, not code coverage |
| **G-14** | testability | no sanitizers and no C static analyser in CI; the 589 lines of bash that *are* the three architecture gates are never linted (284 + 182 + 123) | open — see §5, "Gates that do not exist" |
| **G-15** | scalability, adaptability | exactly one `module_param` exists (`takeover`, `linux/pool_takeover.c:63`), so `POOL_MAX_SESSIONS`, the rekey thresholds and the replay window are compile-time only | open — an operator cannot retune a bound without a rebuild. "Configurable" in `README.md` means *peer*-configurable via CONFIG, within `linux/pool_config.c:69-77` |
| **G-16** | maintainability, compliance | `-Werror` is opt-out on `linux/` userspace tools (`POOL_WERROR ?= 1`, but withheld for `poold` at `linux/Makefile:47-48`) and opt-in on the Windows build (`POOL_WERROR ?= 0`, `windows/Makefile:17`); the MSVC driver build never sets `/WX` | open — reconcile, or record why Windows must be lenient (`pool_win_service.c` pulls in the WDK-only `ntddk.h`, `windows/Makefile:14-16`) |
| **G-17** | analysability | defined-but-unread or shadowed constants: `POOL_MAX_FRAGS` 256 vs the real `frags[16]` (`linux/pool_internal.h:192`); `POOL_DATA_MTU` shadowed by `pool_data_mtu()` (`linux/pool_data.c:21,25-31`); `MODULE_VERSION("1.0")` beside protocol v4; `POOL_RECV_TIMEOUT_MS` re-`#define`d at `linux/pool_main.c:149` | open — one of each is a wrong number a reader will trip over |
| **G-18** | functional suitability, spec drift | `spec/PROTOCOL.md:240` states the rekey threshold as **2³²** packets; both headers say **2²⁸** (`common/pool_proto.h:52`, `linux/pool.h:73`). `failure_modes.feature:3` narrates "52 identified failure modes" in a file carrying **74** scenarios; `COMPLETION_PLAN.md:21,43` still say "8 feature files" where there are **14** | open — correct the spec and the two stale counts |

### Change log

| Date | Change |
|------|--------|
| 2026-12-08 | File added as the V-06 view, referenced from `architecture-description.md` §3 and §8. G-1…G-6 aligned with `architecture-description.md` §8; G-7…G-18 added as quality-model gaps. All numbers counted or read from the tree at HEAD `59f20c2`. |
| 2026-12-08 (second pass) | **G-3 closed** by `scripts/check-traceability.sh` — three checks (scenario existence, one row per `RT-` id, spec→matrix coverage), counts printed, exit 0/1/2 — so §4's "36 failure modes" is measured rather than asserted. **G-4** re-worded against the tree: `model.toml` declares one schema (`:18`) and `grep -n statemachine` matches nothing, so the state-table model is an artifact owed rather than a file expected later. **G-1**'s `toml_section()` citation corrected `:46-50` → `:43-45`. |
| 2026-12-08 (third pass) | §4's "Documented failure modes" row now quotes the CR-3 gate's own verdict line verbatim and cites `make trace` (`Makefile:40`, `:57-58`) as well as the CI step, so the figure traces to a command rather than to a claim. §5's "Gates that do not exist" paragraph names the three gates and their line counts (284 + 182 + 123 = **589**); the figure it used to quote, 467, was a two-gate count and the third gate joined this branch. §5's gate table gains a CR-3 row and its lead-in says which gates read a *document* rather than a build. |
| 2026-12-08 (fourth pass) | **G-1** and **G-5** re-disposed against the tree, and §6's lead-in now says which table wins when the two disagree. The *file* half of G-1 is closed — the duplicate keys and the duplicated four-line comment block are gone from `model.toml` and the gate exits 0 — while the *parse* half is still absent, so G-5 is **open** rather than "closed by CR-4". Stale citations corrected: `model.toml` `:98-116` → `:96-110`, `:70,79` → `:68,72`, `:22-26` → `:22-27`; `check-architecture.sh` `PUBLIC_CONTRACT` `:114` → `:120`. The sentence duplicated in §3 observation 1 is collapsed, and this log is made one contiguous table. **This log now carries four rows:** it had accumulated about a hundred copies of two of them, written by workers appending concurrently. A change log that repeats itself cannot be re-read, so the duplicates are dropped rather than argued about. |
| 2026-12-08 (fifth pass) | Reconciled with `architecture-description.md` §8 after the parallel doc edits. **G-5** no longer quotes §8 as saying "closed by this change (CR-4)" — §8 now disposes G-5 as **open** with the same reasoning, so the row states the verdict and the evidence directly instead of quoting a contradiction that is gone. §6's clause columns re-pointed at verified 42020 clauses, matching §8 row for row: **G-1** and **G-4** `42010 5.3` → `42020 10.4.4`, **G-2** `42010 5.3` → `42020 8.4.3 f`. 42010's text is not on disk, so an unverified 42010 number was never the citation this table wanted; G-3 (`42020 9.4.8`), G-5 (`42020 6.4.5`) and G-6 (`42030 5.3`) were already correct and are unchanged. §6's lead-in keeps its tie-break rule and now says the two tables currently agree on all six dispositions. `stakeholders.md` §3's C-18 row was corrected with it, and `iso-references.md`'s line citations into `architecture-description.md` re-verified against the 322-line file. |
