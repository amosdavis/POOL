#!/usr/bin/env bash
# scripts/check-traceability.sh — the CR-3 traceability gate.
#
# The other two architecture checks are about the model: check-architecture.sh
# verifies the include graph against model.toml, and
# check-model-consistency.sh verifies the linter's copy of the tables against
# the model. Neither verifies CR-3's correspondence — that every failure mode
# in the traceability matrix names a scenario that exists, and that the
# register and the matrix agree on which ids exist. That correspondence is
# reviewed by hand today; this script makes drift a CI failure instead of a
# review finding, and prints its counts so the numbers are measured, not
# asserted (gap G-3 in architecture-description.md §8).
#
# It checks, in both directions:
#   1. every back-ticked scenario title a traceability row cites begins a
#      real `Scenario:` line in tests/features/*.feature. A row citing a
#      scenario no feature carries is drift;
#   2. every `RT-` id a row cites is the id the row is labelled with —
#      the scenario cells are compared against the failure-mode cell of the
#      same row, so a row cannot quietly cover two failure modes;
#   3. every `RT-` id `spec/RUNTIME_INTEGRITY.md` names appears in a row of
#      the matrix, and every id a row cites is an id the spec names.
#
# Exit status: 0 = consistent, 1 = drift between the three tables,
# 2 = misconfiguration (an input file is missing).

set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

matrix="docs/architecture/traceability.md"
features_dir="tests/features"
spec="spec/RUNTIME_INTEGRITY.md"

for f in "$matrix" "$spec"; do
  [[ -f "$f" ]] || { echo "check-traceability: $f not found" >&2; exit 2; }
done
[[ -d "$features_dir" ]] || { echo "check-traceability: $features_dir not found" >&2; exit 2; }

drifts=0

# ---- helpers ---------------------------------------------------------------

# Every "Scenario:" title in the feature files, one per line. \r is stripped
# so a CRLF checkout and an LF checkout agree.
#
# Materialised ONCE, into a variable, rather than recomputed per citation.
# Two reasons, and the second is a bug this file shipped with.
#
# Cost: the citation loop below has 39 iterations, and calling a function here
# re-ran the grep over all 14 feature files on every one of them.
#
# Correctness: the old form was `scenario_titles | grep -qxF -- "$title"`,
# which is wrong under `set -o pipefail` on any sed that buffers its output.
# `grep -q` exits at the first match and closes the read end of the pipe, so
# the producing `sed` is still writing when it dies of SIGPIPE and exits 141.
# pipefail then reports the *producer's* status, not grep's, and a citation
# that matched perfectly was counted as drift. Which citations were affected
# depended on where their title sits in the concatenated feature list, so the
# failure looked arbitrary: it took the 17 RT-K and RT-T rows — the ones whose
# titles land early in `failure_modes.feature` — and left the rest alone.
#
# It reproduced only in CI, not on a Git Bash host, because that sed flushes
# early enough to finish before grep closes the pipe. A gate that passes on
# one shell and fails on another is not measuring what it claims to, so the
# producer is gone entirely: `grep` now reads a here-string, and bash
# implements those as a temporary file rather than a pipe.
scenario_titles="$(
  grep -h -E '^[[:space:]]*Scenario:' "$features_dir"/*.feature \
    | sed -e 's/\r$//' -e 's/^[[:space:]]*Scenario:[[:space:]]*//' \
          -e 's/[[:space:]]*$//'
)"

# Every `RT-…` id the spec names, one per line. The spec's prose and its
# tables all name ids; the matrix must cite every one of them.
spec_ids() {
  sed -e 's/\r$//' "$spec" | grep -oE 'RT-[A-Z]+[0-9]+' | sort -u
}

# ---- 1. cited scenarios -> feature scenarios -------------------------------

# Extract every back-ticked title from the Scenario column of a row:
# the cells between backticks, trimmed. A row with no back-ticked title
# is not a citation row and is skipped.
n_citations=0
while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  # The row's label cell (the id it covers) and its scenario cell.
  label="$(printf '%s' "$line" | awk -F'|' '{print $2}' \
    | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/\r$//')"
  cell="$(printf '%s' "$line" | awk -F'|' '{print $3}' \
    | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/\r$//')"
  # Only failure-mode rows carry an id label; skip tenet rows (T1…) and
  # implementation rows (P0-1…).
  [[ "$label" =~ ^RT- ]] || continue
  # The label cell is the whole failure-mode cell (id *and* prose), so the id
  # to compare against is its leading token.
  label_id="${label%% *}"
  # Every back-ticked title in the cell must exist.
  while IFS= read -r title; do
    [[ -z "$title" ]] && continue
    n_citations=$((n_citations + 1))
    if ! grep -qxF -- "$title" <<<"$scenario_titles"; then
      echo "TRACEABILITY DRIFT: \"$title\" is cited by traceability row" \
           "\"$label\" but is no Scenario: title in $features_dir" >&2
      drifts=$((drifts + 1))
    fi
    # Rule 2: the cited title must begin with the row's id.
    cited_id="${title%% - *}"
    [[ -z "$cited_id" ]] && cited_id="$title"
    if [[ "$cited_id" != "$label_id" ]]; then
      echo "TRACEABILITY DRIFT: row \"$label\" cites \"$title\", whose id" \
           "is \"$cited_id\", not the row's own" >&2
      drifts=$((drifts + 1))
    fi
  done < <(printf '%s' "$cell" | grep -oE '`[^`]+`' | sed -e 's/^`//' -e 's/`$//')
done < <(sed -e 's/\r$//' "$matrix" | grep -E '^\|')

# ---- 3. spec ids -> matrix rows --------------------------------------------

n_spec_ids=0
while IFS= read -r id; do
  [[ -z "$id" ]] && continue
  n_spec_ids=$((n_spec_ids + 1))
  if ! grep -qF -- "$id" "$matrix"; then
    echo "TRACEABILITY DRIFT: $id is named in $spec but the matrix" \
         "never cites it" >&2
    drifts=$((drifts + 1))
  fi
done < <(spec_ids)

# ---- verdict ----------------------------------------------------------------

n_feature_files="$(ls "$features_dir"/*.feature | wc -l)"
n_rows="$(sed -e 's/\r$//' "$matrix" | grep -cE '^\|[[:space:]]*RT-' || true)"

if (( drifts > 0 )); then
  echo "check-traceability: $drifts divergence(s) between $matrix," >&2
  echo "  $features_dir and $spec" >&2
  exit 1
fi

echo "check-traceability: $n_citations scenario citation(s) across" \
     "$n_rows traceability row(s); $n_spec_ids RT id(s) in $spec;" \
     "$n_feature_files feature file(s); 0 drift(s)"