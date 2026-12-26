#!/usr/bin/env bash
# scripts/check-architecture.sh — POOL architecture drift linter (RT-X01).
#
# Enforces the SAMM-style typed layering declared in
# docs/architecture/model.toml. A C #include of a header whose layer is
# strictly OUTERWARD relative to the includer is ARCHITECTURE DRIFT and
# fails CI.
#
# Layer ranks (outermost -> innermost):
#   interface(0) > container(1) > component(2) > framework(3) > frame(4)
#
# A file at rank R may include files at rank >= R (inward or same layer).
# An outward include (rank < R) is drift, UNLESS the target is a declared
# Dependency-Inversion port in model.toml ([ports]).
#
# Exit status: 0 = clean, 1 = drift detected, 2 = linter misconfiguration.
#
# This script intentionally has no Python/TOML dependency so it runs in the
# minimal kernel-build CI image. The layer table is duplicated from
# docs/architecture/model.toml; if you change the model, update both.
#
# Every include is accounted for, so "clean" is meaningful: a source whose
# layer is unknown, an include that resolves to no file, or an include whose
# target has no layer entry are all *counted* and reported on stderr, and any
# of them above 0 fails the run (exit 2). Before RT-X01 was wired into CI the
# only signal was "0 drifts", which a linter resolving no includes at all also
# produced.

set -euo pipefail

# VERBOSE=1 (or POOL_ARCH_VERBOSE=1) traces each source and each include as it
# is resolved, and writes .scratch/all-includes.txt. Off by default: this
# script is wired into CI, and a linter that dumps a line per include on a
# clean run gets ignored. The trace is what you want when you are adding a
# MAPPING entry and wondering why an include is not being seen.
#
# Deliberately NOT `set -x`: that emits ~26k trace lines for the ~300 that
# carry information, because the include loop re-execs grep/sed/canon_path per
# include. The explicit verbose() calls below say the same things legibly.
verbose() {
  [[ "${VERBOSE:-${POOL_ARCH_VERBOSE:-0}}" == "1" ]] && printf 'VERBOSE: %s\n' "$*" >&2
  return 0
}

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

# -- Layer ranks (must match docs/architecture/model.toml [layers]) --
declare -A RANK=(
  [interface]=0 [container]=1 [component]=2 [framework]=3 [frame]=4
)
# Files whose layer is not model.toml-driven: the unit tests and generated
# vectors live under tests/, which the model does not describe.
default_layer_for_test_src="component"

# -- File -> layer mapping (must match docs/architecture/model.toml [mapping]) --
# Each entry: "path:layer". Directory entries apply to every file under them.
declare -a MAPPING=(
  "common/pool_proto.h:interface"
  "common/pool_crypto_policy.h:frame"
  "common/pool_state.h:frame"
  "common/pool_state.c:frame"
  "common/pool_integrity.h:frame"
  "common/pool_platform.h:frame"
  "common/pool_ed25519.h:frame"
  "common/pool_ed25519.c:frame"
  "common/pool_ident.h:frame"
  "common/pool_ident.c:frame"
  "common/pool_hs2.h:frame"
  "common/pool_hs2.c:frame"
  "common/pool_credit.h:frame"
  "common/pool_credit.c:frame"
  "common/pool_win_compat.h:framework"  # Win32 shim; lives with the frame code
                                        # but reaches into windows/, so it is
                                        # a framework adapter (see below)
  "tests/vectors/hs2_vectors.h:frame" # generated vectors (tests/vectors/gen-hs2-vectors.mjs)
  "tests/vectors/v5_vectors.h:frame"  # generated vectors (tests/vectors/gen-v5-vectors.mjs)
  "linux/pool.h:interface"
  "linux/poolctl.c:interface"
  "linux/poold.c:container"
  "linux/pool_main.c:container"
  "linux/pool_internal.h:framework"
  "linux/pool_mlkem.h:framework"  # FIPS 203 contract header. Same layer as
                                   # pool_internal.h, which re-exports its
                                   # sizes; its consumers (pool_pqc.c,
                                   # pool_mlkem.c) are components, so the
                                   # declared component->framework edge
                                   # covers them.
  "linux/pool_takeover.c:component"   # any-port takeover (docs/linux-any-port.md)
  # The build files are framework layer in model.toml; the linux/*.c default
  # below does not cover them (they are not .c files), so they need entries.
  #
  # One entry per path. The duplicates this replaced were harmless to
  # layer_of(), which returns on the first match — but check-model-consistency.
  # 's linter_mapping() reads this table straight out of the file and feeds one
  # loop per line, so a repeated row ran that loop twice and could double-count
  # a drift. Keep this table duplicate-free.
  "linux/Kbuild:framework"
  "linux/Makefile:framework"
  "macos:framework"
  "windows:framework"
  "bridge:framework"
  "shim:framework"
  "relay:framework"
  "vault:framework"
)
# Every other .c under linux/ defaults to "component".
default_layer_for_linux_c="component"

# -- Dependency-Inversion ports (must match [ports]) --
# A file in an inner layer may be included outward only if listed here.
declare -A PORTS=(
  [common/pool_platform.h]=1
  [common/pool_crypto_policy.h]=1
  [common/pool_state.h]=1
  [common/pool_proto.h]=1
  [common/pool_ident.h]=1
  [common/pool_hs2.h]=1
)

# -- Public contract headers (no [ports] entry in model.toml) --
# linux/pool.h is the module's ABI header: the ioctl/command surface and the
# shared structs. Every layer under it includes it, so it is the one header
# that may be included outward without being a declared DI port. Recorded as
# a separate table rather than added to PORTS so that "declared port" and
# "public contract" stay distinguishable in the model.
declare -A PUBLIC_CONTRACT=(
  [linux/pool.h]=1
)

# Canonicalise a repo-relative path: collapse "." and ".." lexically and
# drop redundant separators, without touching the filesystem. Needed because
# "#include "../common/pool_state.h"" arrives here as "linux/../common/..."
# and matched no MAPPING entry, so layer_of() returned "unknown" and the
# include was silently skipped — every cross-directory include was unchecked.
canon_path() {
  local path="$1" out="" seg
  local IFS='/'
  for seg in $path; do
    case "$seg" in
      ''|'.') continue ;;
      '..')
        # Pop the last segment. "${out%/*}" is a no-op when $out holds a
        # single segment (no slash to strip), so handle that explicitly; a
        # leading ".." with nothing to pop stays.
        if [[ "$out" == */* ]]; then
          out="${out%/*}"
        elif [[ -n "$out" && "$out" != ".." ]]; then
          out=""
        else
          out=".."
        fi
        ;;
      *) out="${out:+$out/}$seg" ;;
    esac
  done
  printf '%s' "${out:-.}"
}

# Resolve the layer for a repo-relative path.
layer_of() {
  local p="$1"
  for entry in "${MAPPING[@]}"; do
    local path="${entry%:*}"
    local layer="${entry##*:}"
    if [[ "$p" == "$path" ]]; then echo "$layer"; return; fi
    # Directory prefix match (e.g. "macos" covers "macos/...")
    if [[ -d "$path" && "$p" == "$path"/* ]]; then echo "$layer"; return; fi
  done
  if [[ "$p" == linux/*.c ]]; then echo "$default_layer_for_linux_c"; return; fi
  if [[ "$p" == tests/* ]]; then echo "$default_layer_for_test_src"; return; fi
  echo "unknown"
}

drifts=0
checked=0
skipped_src=0
skipped_unresolved=0
skipped_unknown=0
# Same-layer (rank-equal) edges are legal but only legal under the model's
# declared edges, which permit strictly inward hops. Counted so they are
# visible rather than silently green.
same_layer=0
# Outward edges accepted via PORTS or PUBLIC_CONTRACT.
allowed=0

# Scan every tracked C source/header for #include "..." of repo-local headers.
while IFS= read -r src; do
  rel="${src#"$repo_root"/}"
  src_layer="$(layer_of "$rel")"
  if [[ "$src_layer" == "unknown" ]]; then
    skipped_src=$((skipped_src + 1))
    continue
  fi
  src_rank="${RANK[$src_layer]}"
  verbose "SRC $rel -> $src_layer (rank $src_rank)"

  # Extract repo-local includes: #include "pool_internal.h" etc.
  # Only quotes (not <...>) indicate repo-local headers.
  while IFS= read -r inc; do
    # Resolve the include against the file's directory, then common/ and linux/.
    dir="$(dirname "$rel")"
    candidates=(
      "$(canon_path "$dir/$inc")"
      "common/$inc"
      "linux/$inc"
    )
    tgt=""
    for c in "${candidates[@]}"; do
      if [[ -f "$c" ]]; then tgt="$c"; break; fi
    done
    if [[ -z "$tgt" ]]; then
      verbose "INCX src=$rel inc=$inc -> no repo file (system/third-party)"
      skipped_unresolved=$((skipped_unresolved + 1))
      continue   # system or third-party header
    fi
    tgt_layer="$(layer_of "$tgt")"
    if [[ "$tgt_layer" == "unknown" ]]; then
      verbose "INCX src=$rel inc=$inc -> $tgt has no layer entry"
      skipped_unknown=$((skipped_unknown + 1))
      continue
    fi
    tgt_rank="${RANK[$tgt_layer]}"
    checked=$((checked + 1))
    verbose "INCX src=$rel inc=$inc -> tgt=$tgt tl=$tgt_layer (rank $tgt_rank)"

    # Outward dependency: target rank < source rank.
    if (( tgt_rank < src_rank )); then
      # Allow if target is a declared DI port or a public contract header.
      if [[ "${PORTS[$tgt]:-0}" == "1" ]]; then
        allowed=$((allowed + 1)); continue
      fi
      if [[ "${PUBLIC_CONTRACT[$tgt]:-0}" == "1" ]]; then
        allowed=$((allowed + 1)); continue
      fi
      echo "ARCHITECTURE DRIFT (RT-X01): $rel ($src_layer, rank $src_rank)" \
           "-> $tgt ($tgt_layer, rank $tgt_rank) is outward" >&2
      drifts=$((drifts + 1))
    elif (( tgt_rank == src_rank )); then
      same_layer=$((same_layer + 1))
    fi
  done < <(grep -Eho '^[[:space:]]*#include[[:space:]]*"([^"]+)"' "$src" \
             | sed -E 's/.*"([^"]+)".*/\1/' || true)
done < <(git ls-files '*.c' '*.h')

# Report coverage first, so a failing run also says what it looked at.
c_files="$(git ls-files '*.c' '*.h' | wc -l)"
echo "check-architecture.sh: $checked include(s) checked across $c_files C file(s);" \
     "$allowed outward via port/contract, $same_layer same-layer" >&2

# Optional dump of every resolved include, for eyeballing the layering by hand.
# Created on demand rather than assumed: .scratch/ is gitignored and absent on
# a fresh clone, and an unconditional write here used to make a CLEAN tree exit
# non-zero on the first CI run.
if [[ "${VERBOSE:-${POOL_ARCH_VERBOSE:-0}}" == "1" ]]; then
  mkdir -p "$repo_root/.scratch"
  : > "$repo_root/.scratch/all-includes.txt"
  while IFS= read -r src; do
    rel="${src#"$repo_root"/}"
    while IFS= read -r inc; do
      d="$(dirname "$rel")"
      for c in "$(canon_path "$d/$inc")" "common/$inc" "linux/$inc"; do
        if [[ -f "$c" ]]; then
          printf '%s\t%s\t%s\t%s\n' "$rel" "$inc" "$c" \
            "$(layer_of "$c")" >> "$repo_root/.scratch/all-includes.txt"
          break
        fi
      done
    done < <(grep -Eho '^[[:space:]]*#include[[:space:]]*"([^"]+)"' "$src" \
               | sed -E 's/.*"([^"]+)".*/\1/' || true)
  done < <(git ls-files '*.c' '*.h')
  verbose "wrote .scratch/all-includes.txt ($(wc -l < "$repo_root/.scratch/all-includes.txt") lines)"
fi

if (( drifts > 0 )); then
  echo "check-architecture.sh: $drifts drift(s) detected" >&2
  exit 1
fi
if (( skipped_src + skipped_unresolved + skipped_unknown > 0 )); then
  echo "check-architecture.sh: linter coverage gaps —" >&2
  echo "  sources with no layer entry:      $skipped_src" >&2
  echo "  includes matching no repo file:  $skipped_unresolved" >&2
  echo "  includes whose target has no layer: $skipped_unknown" >&2
  echo "  (add them to MAPPING/PORTS in this script and in docs/architecture/model.toml)" >&2
  exit 2
fi

echo "check-architecture.sh: no architecture drift detected"
exit 0


