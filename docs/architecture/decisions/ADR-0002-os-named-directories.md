# ADR-0002 — Keep OS-named directories; carry layering in `model.toml`

- **Status:** Accepted
- **Date:** 2026-12-08
- **Concerns:** C-09, C-11 (from ../stakeholders.md)
- **Deciders:** Drake Davis

## Context

The layering this repository enforces is a *typed* one: five layers,
`interface > container > component > framework > frame`, declared in
`docs/architecture/model.toml` and enforced by `scripts/check-architecture.sh`
(`model.toml:7-13`, `model.toml:18`). The top-level directories are named
after operating systems and tools, not after layers: `linux/`, `macos/`,
`windows/`, `bridge/`, `shim/`, `relay/`, `vault/`, `common/`.

Four build and packaging paths hard-code those names:

1. `linux/Kbuild:2` sets `obj-m := pool.o` and `linux/Kbuild:6-11` lists the
   object files, including `../common/pool_state.o` and friends — relative
   paths the kernel build resolves against the module directory.
2. `debian/pool-dkms.dkms:3-6` names `build/linux` as the make target and
   `BUILT_MODULE_LOCATION[0]="linux/"` as the module directory. DKMS re-runs
   this against every kernel on the host, so the path is part of the installed
   artefact, not of the source tree.
3. `debian/rules:53-56` copies `linux/*.c`, `linux/Kbuild`, `linux/Makefile`
   and `common/*.c` into `$(DKMS_SRC)/linux` and `$(DKMS_SRC)/common` — two
   named directories, by name.
4. `linux/Makefile:53-61`, `bridge/Makefile:45,53`, `relay/Makefile:23,30`,
   `vault/Makefile:23,30` and `shim/Makefile:32,41` all reach
   `../scripts/stamp-pin.sh` by a relative `../`, and `linux/Makefile:71-72`
   installs into `$(DESTDIR)/usr/sbin` with `pool.ko` going to a
   `/lib/modules/.../extra` path.

`.github/workflows/kernel-build.yml:5-29` filters on `linux/**`, `common/**`,
`bridge/**`, `relay/**`, `shim/**`, `vault/**`, `windows/**`, `macos/**` and
`docs/architecture/**`. A rename would have to be repeated in that filter or
the linter would stop running on the directories it lints.

The mapping is deliberately not one-directory-per-layer: `linux/` contains
`pool.h` (interface), `poolctl.c` (interface), `pool_main.c` (container),
twenty-odd `component` files, `pool_internal.h` and `pool_mlkem.h`
(framework) and `Kbuild`/`Makefile` (framework) — `model.toml:31-79`.

## Decision

Keep the OS-named and tool-named top-level directories. Do not rename them to
`protocol/`, `crypto/`, `transport/`, `adapters/`.

- Carry the layering in `docs/architecture/model.toml` as the single declared
  source of layer intent, and let `scripts/check-architecture.sh` enforce it.
- Map files, not directories, wherever a directory holds more than one layer.
  A directory entry (`macos`, `windows`, `bridge`, `shim`, `relay`, `vault`) is
  permitted only where every file under it is in that one layer.
- Record the intent for a human reader in
  `docs/architecture/overview.md` §"Why the directories are still OS-named"
  and the intent-first map above it, rather than in the directory names.
- When a file's layer changes, change `model.toml` **and** the linter's
  `MAPPING`/`PORTS`/`RANK` tables in the same commit
  (`scripts/check-model-consistency.sh` fails otherwise).

## Consequences

**Cheaper:**

- The kernel build, DKMS packaging and the CI path filters keep working
  unchanged. A rename touches `linux/Kbuild`, `debian/pool-dkms.dkms`,
  `debian/rules`, six Makefiles and one workflow filter — five artefacts that
  are not the architecture.
- `linux/Kbuild:6-11` keeps linking **one** `common/pool_state.o`, which is the
  point: "Built from ../common via VPATH so the kernel links one canonical
  implementation instead of each call site open-coding it"
  (`linux/Kbuild:3-5`). The same object is linked by `windows/Makefile`'s
  user-mode engine build.
- The typed model is machine-checkable, so the names do not have to carry the
  layering. That is why the layering survives at all: it is checked on every
  push (`kernel-build.yml:51-62`), not asserted in a document.

**More expensive:**

- A first-time reader cannot see the layering from `ls`. The overview carries
  it, and that is a second artefact to keep true.
- Two sources of truth exist by necessity: `model.toml` and the linter's
  hand-copied tables. The linter header says why — "no Python/TOML
  dependency so it runs in the minimal kernel-build CI image"
  (`scripts/check-architecture.sh:18-20`) — and
  `scripts/check-model-consistency.sh:4-8` exists precisely because
  "'If you change the model, update both' is a manual rule, and manual rules
  drift". That script is the cost of this decision, paid up front.
- The linter has default rules (`linux/*.c` → component, `tests/*` →
  component, `scripts/check-architecture.sh:52-53`, `:100-101`) that the model
  does not declare, so `check-model-consistency.sh:104-118` has to carry a
  documented-exceptions list. Every new default is a new exception.

**A future maintainer must now:**

- Edit `model.toml` and the linter in one commit, and run
  `bash scripts/check-model-consistency.sh` before pushing.
- Not add a directory entry to `MAPPING` for a directory that holds two
  layers. The entry would be right for most files and wrong for the rest, and
  `layer_of()` takes the first match (`scripts/check-architecture.sh:154-168`).
- Put a new layer-carrying directory in the `kernel-build.yml` path filter as
  well as in `model.toml`, or the linter stops running on it.

## Alternatives rejected

- **Rename to intent-named directories** (`protocol/`, `crypto/`,
  `transport/`, `adapters/`) — the pure Clean Architecture move. Rejected
  because four build artefacts encode the current names: `linux/Kbuild:6-11`
  (relative `../common/*.o` paths), `debian/pool-dkms.dkms:3,6`
  (`build/linux`, `BUILT_MODULE_LOCATION[0]="linux/"`), `debian/rules:55-56`
  (two named `install -d` targets) and the `../scripts/stamp-pin.sh` relative
  paths in six Makefiles. The rename buys legibility that `model.toml` and
  `overview.md` already deliver, and costs a DKMS-visible path change.
- **One directory per layer, files moved between them.** Rejected because
  `linux/` would have to split across all five layers, and `pool.h`,
  `poolctl.c`, `pool_main.c`, `pool_crypto.c` and `Kbuild` would end up in
  five different trees — five trees that DKMS, `Kbuild` and the CI path filter
  each have to know about. `linux/pool_mlkem.h` is `framework` and
  `linux/pool_mlkem.c` is `component` (`model.toml:70-74`): the split is by
  contract, not by directory, and moving files would hide that.
- **Generate the linter's tables from `model.toml` at CI time.** Rejected on a
  hard constraint, not a preference: the linter runs in the minimal
  kernel-build image with no TOML parser (`scripts/check-architecture.sh:18-20`),
  and `kernel-build.yml` installs only `linux-headers`, `build-essential`,
  `bc` and `kmod` (`kernel-build.yml:65-67`). Generating would add Python to
  the one job whose whole purpose is to build a kernel module. The duplication
  is the price, and `check-model-consistency.sh` is the enforcement.
- **Drop the typed model and rely on directory names.** Rejected because the
  model catches a drift the names cannot: RT-X01's realisation is "a component
  or platform adapter that … re-implements a crypto primitive instead of
  routing through `pool_crypto.c`" (`spec/RUNTIME_INTEGRITY.md:524-541`). Both
  files are in `linux/`. Only a layer model sees the difference.
- **Leave the layering implicit and documented in prose only.** Rejected on
  evidence: before the linter was wired into CI it "has been in the tree and
  never been run by anything — no job, no Makefile target — which is how a
  drift it was supposed to catch survived"
  (`kernel-build.yml:38-41`). A rule nobody runs is a comment.

## ISO clause that makes this architectural

- **ISO/IEC/IEEE 42020:2019, 8.4.9 d) and e)** — "Map affected entities and
  other architectures to relevant architecture concepts, properties and other
  attributes" and "Formulate principles and precepts expected to be used during
  execution of the life cycle processes". Verified against
  `papers/42020/text/076-8-4-9-relate-the-architecture-to-other-architectures-and-to-releva.md`.
  The build system is one of those "relevant entities"; keeping the OS-named
  directories is the mapping decision, and "the layering lives in the model,
  not in the names" is the precept.
- **ISO/IEC/IEEE 42020:2019, 5.6 (Relationship of architecture to design)** —
  verified against
  `papers/42020/text/042-5-6-relationship-of-architecture-to-design.md`. It
  states that "Interfaces and interactions between elements are defined at a
  level of detail necessary to convey the architectural intent and could be
  further refined in the Design Definition process", and that "An effective
  architecture guides the design activities in such a way that it allows for
  maximum flexibility in the design tradespace." Directory names are the
  Design Definition's business; the model is the architecture's.
- **ISO/IEC/IEEE 42020:2019, Annex E.2.1 (architecture as constraint)** —
  verified against
  `papers/42020/text/111-e-2-architecture-concepts.md`. One of its listed
  reasons for constraining a design space is "to avoid limitations on entity
  re-use"; the `common/` frame objects are re-used by `pool.ko`, by
  `pool_service.exe` and by the macOS/BSD daemon, and a per-OS rename would
  have broken that reuse rather than clarified it.
- **ISO/IEC/IEEE 42020:2019, 8.4.8 f) 1) (enablers: model kinds)** — verified
  against `papers/42020/text/075-8-4-8-capture-architecture-concepts-and-properties.md`:
  the enablers a description is built with include *"architecture viewpoints,
  modeling methods and view generation methods, model kinds"*. This is the claim
  that used to rest on 42010's `5.3`.
- **ISO/IEC/IEEE 42010:2022, clause 5.3 (model kinds)** — *clause number taken
  from `../architecture-description.md` §3 and §4; not independently verified
  against the 42010 text, and the edition year is carried from the same
  secondary account — see that file's §1 note.* A typed layer model is one model
  kind; the decision to express layering in it rather than in names is a
  model-kind decision.
- **ISO/IEC/IEEE 42020:2019, Annex F.2 (model kinds as an enabling resource)**
  — verified against
  `papers/42020/text/122-annex-f-informative-architecture-enablement-and-process-enabling-resources.md`,
  which lists "Model kinds: Conventions for a type of modeling, to address
  specific types of concerns" among the architecture process enabling
  resources. `model.toml` plus its three linters are POOL's enablement.

## Evidence

- `docs/architecture/model.toml:7-13` — the five layers and the drift rule.
- `docs/architecture/model.toml:18` — `schema = "pool.architecture.v1"`.
- `docs/architecture/model.toml:31-79` — the directory-to-layer mapping, with
  `linux/` spanning interface, container, component and framework.
- `docs/architecture/model.toml:70-74` — `pool_mlkem.h` framework,
  `pool_mlkem.c` component.
- `docs/architecture/overview.md:71-83` — "Why the directories are still
  OS-named", the prose this ADR formalises.
- `linux/Kbuild:2-11` — `obj-m`, and the `pool-y` list including
  `../common/*.o`.
- `linux/Kbuild:3-5` — the one-canonical-implementation comment.
- `debian/pool-dkms.dkms:3-6` — `build/linux` and `BUILT_MODULE_LOCATION[0]`.
- `debian/rules:52-57` — the two named DKMS install directories.
- `linux/Makefile:53-61`, `linux/Makefile:71-72` — relative `../scripts/` and
  the install layout.
- `bridge/Makefile:45,53`; `relay/Makefile:23,30`; `vault/Makefile:23,30`;
  `shim/Makefile:32,41` — the same relative path, four more times.
- `.github/workflows/kernel-build.yml:5-29` — the path filter.
- `.github/workflows/kernel-build.yml:38-41` — the linter that "has been in
  the tree and never been run by anything".
- `.github/workflows/kernel-build.yml:51-62` — the two linter steps.
- `.github/workflows/kernel-build.yml:65-67` — the minimal CI package set.
- `scripts/check-architecture.sh:18-20` — "no Python/TOML dependency".
- `scripts/check-architecture.sh:52-53`, `:100-101` — the default layer rules.
- `scripts/check-architecture.sh:154-168` — `layer_of()`'s first-match order.
- `scripts/check-model-consistency.sh:4-8` — why the tie-breaker exists.
- `scripts/check-model-consistency.sh:104-118` — the documented-exceptions
  list (`common/pool_win_compat.h`, `tests/vectors/hs2_vectors.h`).
- `spec/RUNTIME_INTEGRITY.md:524-541` — RT-X01, the drift the model catches.

## Related

- [ADR-0005](ADR-0005-dependency-inversion-ports.md) — the ports this ADR's
  model declares. Without them the layering has no legal way across a layer
  boundary, and the OS-named directories would have to change to satisfy it.
- [ADR-0001](ADR-0001-fixed-cipher-suite.md) — the fixed suite lives in
  `common/pool_crypto_policy.h`, a frame-layer file that an OS-named directory
  does not advertise.
- [ADR-0003](ADR-0003-iso-42010-conformance.md) — the model kind this ADR
  chooses is one of 42010's seven element types.
- `docs/architecture/overview.md` §"Layered architecture" and §"Why the
  directories are still OS-named".
- `docs/architecture/protocol-architecture.md` — the C1–C48 component view,
  where the layer of each element is stated per component.
- `spec/RUNTIME_INTEGRITY.md` §2.5 (RT-X01).
- `linux/Kbuild`, `debian/pool-dkms.dkms`, `debian/rules`.
