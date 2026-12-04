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

set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

# -- Layer ranks (must match docs/architecture/model.toml [layers]) --
declare -A RANK=(
  [interface]=0 [container]=1 [component]=2 [framework]=3 [frame]=4
)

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
  "linux/pool.h:interface"
  "linux/poolctl.c:interface"
  "linux/poold.c:container"
  "linux/pool_main.c:container"
  "linux/pool_internal.h:framework"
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
  echo "unknown"
}

drifts=0

# Scan every tracked C source/header for #include "..." of repo-local headers.
while IFS= read -r src; do
  rel="${src#$repo_root/}"
  src_layer="$(layer_of "$rel")"
  [[ "$src_layer" == "unknown" ]] && continue
  src_rank="${RANK[$src_layer]}"

  # Extract repo-local includes: #include "pool_internal.h" etc.
  # Only quotes (not <...>) indicate repo-local headers.
  while IFS= read -r inc; do
    [[ -z "$inc" ]] && continue
    # Resolve the include against the file's directory, then common/ and linux/.
    dir="$(dirname "$rel")"
    candidates=(
      "$dir/$inc"
      "common/$inc"
      "linux/$inc"
    )
    tgt=""
    for c in "${candidates[@]}"; do
      if [[ -f "$c" ]]; then tgt="$c"; break; fi
    done
    [[ -z "$tgt" ]] && continue   # system or third-party header
    tgt_layer="$(layer_of "$tgt")"
    [[ "$tgt_layer" == "unknown" ]] && continue
    tgt_rank="${RANK[$tgt_layer]}"

    # Outward dependency: target rank < source rank.
    if (( tgt_rank < src_rank )); then
      # Allow if target is a declared DI port.
      if [[ "${PORTS[$tgt]:-0}" == "1" ]]; then continue; fi
      echo "ARCHITECTURE DRIFT (RT-X01): $rel ($src_layer, rank $src_rank)" \
           "-> $tgt ($tgt_layer, rank $tgt_rank) is outward" >&2
      drifts=$((drifts + 1))
    fi
  done < <(grep -Eho '^[[:space:]]*#include[[:space:]]*"([^"]+)"' "$src" \
             | sed -E 's/.*"([^"]+)".*/\1/' || true)
done < <(git ls-files '*.c' '*.h')

if (( drifts > 0 )); then
  echo "check-architecture.sh: $drifts drift(s) detected" >&2
  exit 1
fi

echo "check-architecture.sh: no architecture drift detected"
exit 0
