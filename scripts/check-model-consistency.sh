#!/usr/bin/env bash
# scripts/check-model-consistency.sh — the model.toml <-> linter tie-breaker.
#
# scripts/check-architecture.sh carries its own copy of the layer table
# because it must run in the minimal kernel-build CI image, with no Python and
# no TOML parser. "If you change the model, update both" is a manual rule, and
# manual rules drift: this script makes that drift a CI failure instead of a
# review finding.
#
# It checks, in both directions:
#   1. every [mapping] path in docs/architecture/model.toml is resolvable in
#      the linter to the SAME layer — either as an explicit MAPPING entry, a
#      directory entry covering it (macos, windows, bridge, shim, relay,
#      vault), or the linter's documented default (linux/*.c and tests/* are
#      "component");
#   2. every linter MAPPING entry appears in the model — explicitly, under a
#      model directory entry, or as one of the linter's documented extras
#      (common/pool_win_compat.h, tests/vectors/hs2_vectors.h,
#      tests/vectors/v5_vectors.h);
#   3. every [ports] path in the model is a linter PORTS entry and vice versa;
#   4. the [layers] ranks in the model match the linter's RANK table.
#
# Exit status: 0 = consistent, 1 = drift between the two tables.

set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

model="docs/architecture/model.toml"
linter="scripts/check-architecture.sh"

[[ -f "$model" ]] || { echo "check-model-consistency: $model not found" >&2; exit 1; }
[[ -f "$linter" ]] || { echo "check-model-consistency: $linter not found" >&2; exit 1; }

drifts=0

# ---- helpers ---------------------------------------------------------------

# Print the body of a [section] of the TOML file, up to the next section.
# The sed range ends on the next header when there is one; the file's last
# section has none, so drop header lines rather than the final line, which
# for the last section is its last entry.
toml_section() {
  sed -n "/^\[$2\]/,/^\[/p" "$model" | sed -e '1d' -e '/^\[/d'
}

# The linter's MAPPING table as "path:layer" lines.
linter_mapping() {
  sed -n '/^declare -a MAPPING=(/,/^)/p' "$linter" | grep -E '^\s*"' | sed -E 's/^\s*"([^"]+)".*/\1/'
}

# The linter's PORTS keys.
linter_ports() {
  sed -n '/^declare -A PORTS=(/,/^)/p' "$linter" | grep -E '^\s*\[' | sed -E 's/^\s*\[([^]]+)\]=.*/\1/'
}

# The linter's RANK table as "layer=rank" lines. The table is one line
# ([interface]=0 [container]=1 ...), so extract each [name]=rank pair with
# grep -o rather than assuming one entry per line.
linter_ranks() {
  sed -n '/^declare -A RANK=(/,/^)/p' "$linter" \
    | grep -oE '\[[a-z]+\]=[0-9]+' \
    | sed -E 's/^\[([a-z]+)\]=([0-9]+)$/\1=\2/'
}

# Does the linter resolve $1 to layer $2 (explicitly, via a directory entry,
# or via its documented default)? Returns 0 when it does.
linter_resolves() {
  local p="$1" layer="$2" entry
  # explicit entry
  if linter_mapping | grep -qxF "$p:$layer"; then
    return 0
  fi
  # directory entry covering it (macos/..., windows/..., ...)
  local d
  for d in macos windows bridge shim relay vault; do
    if [[ "$p" == "$d"/* ]] && linter_mapping | grep -qxF "$d:$layer"; then
      return 0
    fi
  done
  # the linter's documented defaults
  if [[ "$p" == linux/*.c && "$layer" == "component" ]]; then
    return 0
  fi
  if [[ "$p" == tests/* && "$layer" == "component" ]]; then
    return 0
  fi
  return 1
}

# ---- 1. model [mapping] -> linter ------------------------------------------

while IFS= read -r line; do
  path="$(printf '%s' "$line" | sed -E 's/^"([^"]+)".*/\1/')"
  layer="$(printf '%s' "$line" | sed -E 's/.*=[[:space:]]*"([^"]+)".*/\1/')"
  [[ -z "$path" || "$path" == "$line" ]] && continue
  if ! linter_resolves "$path" "$layer"; then
    echo "MAPPING DRIFT: $path ($layer) is in model.toml [mapping]" \
         "but the linter does not resolve it to that layer" >&2
    drifts=$((drifts + 1))
  fi
done < <(toml_section x mapping | grep -E '^"' || true)

# ---- 2. linter MAPPING -> model [mapping] ----------------------------------

# Entries the linter legitimately carries that the model does not declare:
# the Win32 shim header (a framework adapter that lives with the frame code)
# and the generated test vectors. Anything NEW here is drift.
is_linter_extra() {
  case "$1" in
    common/pool_win_compat.h|tests/vectors/hs2_vectors.h|tests/vectors/v5_vectors.h) return 0 ;;
    *) return 1 ;;
  esac
}

while IFS= read -r entry; do
  path="${entry%:*}"
  layer="${entry##*:}"
  # explicit model entry
  if toml_section x mapping | grep -qE "^\"$path\"[[:space:]]*=[[:space:]]*\"$layer\""; then
    continue
  fi
  # a model directory entry covering it
  covered=0
  for d in macos windows bridge shim relay vault; do
    if [[ "$path" == "$d"/* ]] && toml_section x mapping | grep -qE "^\"$d\"[[:space:]]*=[[:space:]]*\"$layer\""; then
      covered=1; break
    fi
  done
  [[ "$covered" == "1" ]] && continue
  # a documented linter extra
  is_linter_extra "$path" && continue
  # the linter's own default rules covering a model entry that omits them is
  # fine (case 1 handles the model side); an entry here with no model basis is
  # drift unless it is one of the defaults themselves, which are not entries.
  echo "MAPPING DRIFT: $entry is in the linter's MAPPING table but has no" \
       "model.toml [mapping] basis" >&2
  drifts=$((drifts + 1))
done < <(linter_mapping)

# ---- 3. ports ---------------------------------------------------------------

while IFS= read -r line; do
  path="$(printf '%s' "$line" | sed -E 's/^"([^"]+)".*/\1/')"
  [[ -z "$path" || "$path" == "$line" ]] && continue
  if ! linter_ports | grep -qxF "$path"; then
    echo "PORTS DRIFT: $path is a [ports] entry in model.toml but missing" \
         "from the linter's PORTS table" >&2
    drifts=$((drifts + 1))
  fi
done < <(toml_section x ports | grep -E '^"' || true)

while IFS= read -r p; do
  [[ -z "$p" ]] && continue
  if ! toml_section x ports | grep -qE "^\"$p\""; then
    echo "PORTS DRIFT: $p is in the linter's PORTS table but not in" \
         "model.toml [ports]" >&2
    drifts=$((drifts + 1))
  fi
done < <(linter_ports)

# ---- 4. ranks ---------------------------------------------------------------

while IFS= read -r line; do
  name="$(printf '%s' "$line" | sed -E 's/^([a-z]+)[[:space:]]*=.*/\1/')"
  rank="$(printf '%s' "$line" | sed -E 's/.*rank[[:space:]]*=[[:space:]]*([0-9]+).*/\1/')"
  [[ -z "$name" || "$name" == "$line" ]] && continue
  if ! linter_ranks | grep -qxF "$name=$rank"; then
    echo "RANK DRIFT: model.toml [layers] says $name = $rank, the linter's" \
         "RANK table disagrees" >&2
    drifts=$((drifts + 1))
  fi
done < <(toml_section x layers | grep -E '^[a-z]+[[:space:]]*=' || true)

# ---- verdict ----------------------------------------------------------------

if (( drifts > 0 )); then
  echo "check-model-consistency: $drifts divergence(s) between $model and" >&2
  echo "  $linter — update BOTH in the same change (the linter header says so too)" >&2
  exit 1
fi
echo "check-model-consistency: model.toml and the linter's tables agree"
exit 0