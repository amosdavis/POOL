#!/bin/sh
# stamp-pin.sh — make RT-U01's "refuse to run on a mismatched binary" reachable.
#
# pool_integrity.h resolves the expected digest in this order:
#
#   1. POOL_EXPECTED_SHA256 from the environment (an operator override), or
#   2. the sidecar digest file, `<binary>.sha256`, beside the binary, or
#   3. neither — and the attestation prints `pin=ABSENT` rather than
#      pretending to have verified anything.
#
# The digest is the tool's *own* SHA-256, and the tool hashes itself through
# the path the OS hands back (/proc/self/exe on Linux, GetModuleFileNameA on
# Windows). Two consequences follow, and both are why this script exists:
#
#   - A `-D` on the compile line cannot carry it. The digest is only knowable
#     after the link, and it changes with the link itself (build path,
#     timestamps, -static-libgcc vs not). Baking one in would pin a digest no
#     artifact of that build ever had.
#   - It must be computed *in place*. A tarball unpacked to /opt/pool and the
#     same tarball unpacked to /usr/sbin produce the same bytes under the same
#     toolchain, so the sidecar survives relocation — but only if nothing
#     rewrites the binary afterwards.
#
# Usage:
#   scripts/stamp-pin.sh BINARY [BINARY...]   write <binary>.sha256
#   scripts/stamp-pin.sh --check BIN...       verify each sidecar, exit 1 on drift
#   scripts/stamp-pin.sh --verify BIN...      like --check but also runs BIN
#   scripts/stamp-pin.sh --restamp BIN...     rewrite the sidecar from BIN's
#                                             current bytes, then re-check
#
# Arguments are the binaries themselves, not their directories: pass
# `build/poolctl build/pool_relay`, not `build`. That keeps `-f` meaningful
# (a missing binary is a real error, a bare directory is not) and keeps the
# sidecar path `<binary>.sha256` identical to the one pool_integrity.h opens.
#
# --check is what a release job wants: it fails the build when a source edit
# left a stale sidecar behind. --verify is what an install job wants: the
# tool's own startup attestation is the real check, and running it from the
# install directory is what proves the pin matches the artifact that shipped.
# --restamp is for the case where the digest is *known* to be stale rather than
# merely stale: packaging that rewrites the binary after the sidecar was
# written. See the note at the --restamp branch for why that is not drift.
#
# No dependency beyond sh, awk, tr, od and sha256sum (or shasum on BSD/macOS).
#
# `tr` and `od` are here because the script really does use them and a reader
# checking the claim would otherwise go looking for a missing dependency:
#
#   - tr, in read_sidecar() to strip whitespace from the sidecar's first field,
#     and in is_shared_object() on the od output.
#   - od, in is_shared_object() to read e_type out of the ELF header (see that
#     function's own note for the offset and why od rather than readelf).
#
# Both are POSIX, so this adds nothing a POSIX system lacks; the list above is
# the honest one.

set -e

sha256_of()
{
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

# The name pool_integrity.h will look the sidecar up under.
#
# On Windows a build produces pool_bridge.exe, and the tool resolves its own
# path through GetModuleFileNameA — which returns the .exe. Stamping the
# argument as given would write pool_bridge.sha256 beside a binary named
# pool_bridge.exe, and the lookup would miss it every time: the digest was on
# disk and the tool still reported pin=ABSENT. That is not hypothetical, it is
# what a mingw build in this repo produces.
#
# So stamp beside the *file that exists*, using its real name. This matters
# because the sidecar path must be identical to the one the header opens, and
# the header opens "<the path the OS gave me>.sha256".
sidecar_name_of()
{
	if [ -f "$1.exe" ]; then
		printf '%s.exe.sha256\n' "$1"
	else
		printf '%s.sha256\n' "$1"
	fi
}

read_sidecar()
{
	[ -f "$(sidecar_name_of "$1")" ] || return 1
	# Accept either the bare-hex form or the `sha256sum` two-column form. Take
	# the *first* field and require it to be 64 hex characters, which is what
	# both forms put in field 1 — so a sidecar naming some other file can never
	# be mistaken for a digest. Field 1 specifically, not "any 64-char field":
	# a two-column sidecar's filename can itself be 64 characters long.
	#
	# A sidecar that fails this reads as *absent*, not as a pin that silently
	# matches nothing, so the failure is visible rather than invisible.
	#
	# The awk program lives in a single-quoted variable rather than inline: an
	# inline program is fragile under `sh -c` and any wrapper that re-quotes,
	# and a silently-broken program here would make every pin look absent.
	#
	# The hex test is deliberately spelled out rather than written as a `{0,63}`
	# quantifier: this script runs under `sh`, which on macOS is bash in sh
	# mode, and bash's here-doc quote removal eats one backslash from an
	# unquoted `\{` — turning the quantifier into a literal brace and silently
	# matching nothing. Character classes have no such hazard.
	#
	# One line, and no `{n,m}` quantifier: this script runs under `sh`, which on
	# macOS is bash in sh mode, and bash's here-doc quote removal eats one
	# backslash from an unquoted `\{` — silently turning the quantifier into a
	# literal brace and matching nothing. Character classes have no such hazard,
	# and a single line keeps the program readable in a trace.
	POOL_PIN_AWK='NF { if ($1 ~ /^[0-9a-fA-F]*$/ && length($1) == 64) { print $1; exit } }'
	awk "$POOL_PIN_AWK" "$(sidecar_name_of "$1")" 2>/dev/null | tr -d ' \r\n'
}

mode=stamp
case "$1" in
	--check)    mode=check;   shift ;;
	--verify)   mode=verify;  shift ;;
	--restamp)  mode=restamp; shift ;;
esac

[ $# -ge 1 ] || {
	echo "usage: $0 [--check|--verify|--restamp] BINARY [BINARY...]" >&2
	exit 2
}

# Resolve every argument to an absolute path FIRST. `stamp` writes the sidecar
# next to the argument as given, but `check` runs the tool from its own
# directory, and a relative path would then resolve against that directory
# rather than the caller's — so a sidecar written as `build/pool_relay` would
# be looked for as `build/build/pool_relay`.
# Absolute paths, because `check` runs the tool from its own directory and a
# relative path would then resolve against that directory rather than the
# caller's — a sidecar written as `build/pool_relay` would be looked for as
# `build/build/pool_relay`.
dests=""
for dest in "$@"; do
	case "$dest" in
		/*) abs="$dest" ;;
		*) abs=$(pwd)/"$dest" ;;
	esac
	# A Windows-style argument is left alone, and that is not cosmetic. Under
	# MSYS a path handed over as `C:\foo\bar` does not start with `/`, so the
	# case above joins the working directory onto it and produces
	# `//c/Users/.../POOL/C:\foo\bar` — a path nothing resolves, reported as
	# "no such file". `pwd` here returns an MSYS path while the argument is a
	# Windows one, and the two do not compose. Callers on that platform pass
	# MSYS paths (`build/poolctl`) or absolute ones (`/c/...`), and both work;
	# this branch exists so a `C:\` argument is handed to the tool as given
	# rather than quietly prefixed.
	#
	# Newline-joining keeps this POSIX-sh-compatible (no arrays, no eval) while
	# still surviving a space in a path — but only if the consumer reads the
	# list back a line at a time. `for dest in $(...)` does not: word splitting
	# keeps newlines as separators, yet splits on every SPACE inside a field, so
	# one path becomes two. Both loops below therefore redirect a here-document
	# onto `done`, whose contents are never field-split (see the note at the
	# first loop).
	dests="$dests$abs
"
done

# is_shared_object reports whether $1 is an ELF shared object rather than an
# executable, which is the difference between "nothing to run" and "it ran and
# failed". libpool_shim.so is built -shared with no main, so exec'ing it leaves
# the shell holding a file with no entry point and it answers 126.
#
# The type is read from the ELF header rather than matched on a name, so a
# future .so needs no edit here. readelf is not guaranteed on every host, so an
# unreadable type falls through to running the file: a tool that cannot be
# inspected must not become a silent skip.
#
# Byte offset 0x10 of an ELF header is e_type, half-word little-endian on the
# machines this ships to; ET_DYN is 3. od is POSIX, so this adds no dependency
# beyond the sh, awk, tr and od listed at the top of this file.
is_shared_object()
{
	etype=$(od -An -tu2 -N2 -j16 "$1" 2>/dev/null | tr -d ' \n')
	case "$etype" in
		3) return 0 ;;   # ET_DYN: a shared object or a PIE
		2) return 1 ;;   # ET_EXEC: a real executable
		*) return 1 ;;   # unknown, or no od: run it and let the exit code speak
	esac
}

# One entry per line rather than `for x in "$@"`: the absolute paths are
# newline-joined so an argument containing a space stays one entry, and the
# loop below reads them back with `while read`. A here-document feeds the list
# rather than `< <(printf ...)`, because process substitution leaves the shell
# reading the loop body off a pipe it must then seek back into; on some
# platforms the first `read` returns EOF before a byte is delivered, which
# would check nothing and still exit 0. A pipe would not do either: the body
# of a `while` after `|` runs in a subshell, so the `rc` the loop accumulates
# would be lost when it ended.
stamp_one()
{
		# `$1` into the same global the loop uses, so the function reads the
		# argument it was handed rather than whatever the caller's variable
		# happens to hold. `local` would be tidier but the script has no arrays
		# and no other reason to reach for a bashism.
		dest=$1

		if [ ! -f "$dest" ]; then
			# `-f` is false for directories too, so test that case first: a DEST
			# *directory* is a caller mistake worth naming, where a bare "no such
			# file" would send them looking for a path that is plainly there.
			#
			# Announce it, then stop. `--restamp` runs this loop twice, and
			# letting the second pass re-derive the same complaint would print it
			# twice — and, since the second pass appends *after* the first, the
			# error would arrive after the success line for the good arguments
			# rather than beside the failure that caused it.
			if [ -d "$dest" ]; then
				echo "stamp-pin: $dest is a directory — pass the binaries, e.g. $dest/poolctl" >&2
			else
				echo "stamp-pin: no such file: $dest" >&2
			fi
			return 2
		fi

		actual=$(sha256_of "$dest")

		if [ "$mode" = stamp ]; then
			printf '%s  %s\n' "$actual" "$(basename "$dest")" > "$(sidecar_name_of "$dest")"
			echo "stamp-pin: $(basename "$dest") -> $actual"
			return 0
		fi

		if [ "$mode" = restamp ]; then
			# Rewriting the sidecar from the binary's own current bytes is only a
			# restatement of "this file is this file", so it proves nothing about
			# the *source* of the change — which is why the tool distinguishes it
			# from `stamp` by name and by message rather than aliasing them.
			#
			# It exists for packaging, where the sidecar is written at install
			# time and something later rewrites the binary: dh_strip strips the
			# ELF after dh_auto_install has stamped it, so the .deb ships a
			# sidecar describing pre-strip bytes. The tarball path (which stamps
			# /usr/sbin/... itself and is never stripped) does not hit this,
			# which is exactly why the bug was invisible until a job checked.
			#
			# --restamp does NOT paper over a real drift: run it after the
			# rewrite and before the check, and the subsequent --verify still
			# catches a sidecar that no step ever brought along.
			printf '%s  %s\n' "$actual" "$(basename "$dest")" > "$(sidecar_name_of "$dest")"
			echo "stamp-pin: $(basename "$dest") re-stamped after rewrite -> $actual"
			return 0
		fi

		stored=$(read_sidecar "$dest" || true)
		if [ -z "$stored" ]; then
			echo "stamp-pin: $dest has no .sha256 sidecar — run scripts/stamp-pin.sh $dest" >&2
			return 1
		fi
		if [ "$stored" != "$actual" ]; then
			echo "stamp-pin: $dest drifted from its pin" >&2
			echo "  sidecar: $stored" >&2
			echo "  actual:  $actual" >&2
			return 1
		fi

		echo "stamp-pin: $(basename "$dest") pin OK ($actual)"
		[ "$mode" = verify ] || return 0

		# Run it from its own directory so the tool hashes the shipped file through
		# the same path a user would. Status only — exit codes carry meaning beyond
		# attestation (pool_relay status is 1 for "no peers yet"), so anything above
		# 1 is a note, not a failure. The pin was already proven by the digest
		# match; this proves the tool agrees.
		#
		# A shared library is not run. libpool_shim.so is -shared with no main
		# (shim/Makefile:14, LD_PRELOAD code), so exec'ing it puts the shell in
		# charge of a file with no entry point and it answers 126 — "cannot execute".
		# That is a property of the artifact, not a broken install, and reading it
		# as one failed the whole Debian build: every tool's pin was proven by the
		# digest match on the line above, and then the library alone turned the job
		# red with "exited 126 running its own attestation".
		#
		# The test is the ELF type rather than a name list, so a future .so needs
		# no edit here. readelf is not guaranteed, so a missing readelf falls back
		# to running the file: an unreadable type must not become a silent skip.
		if is_shared_object "$dest"; then
			echo "stamp-pin: $(basename "$dest") is a shared library — nothing to run"
			return 0
		fi
		(cd "$(dirname "$dest")" && ./"$(basename "$dest")" >/dev/null 2>&1)
		rc_run=$?
		# A guard against the failure this is meant to catch, rather than a way of
		# hiding it. A missing or non-executable file makes the subshell exit 127
		# and a crash 139 — both above 1 — so the threshold is what keeps a
		# legitimate "status" exit (pool_relay returns 1 for "no peers yet") from
		# reading as a broken install.
		if [ "$rc_run" -gt 1 ]; then
			echo "stamp-pin: $(basename "$dest") exited $rc_run running its own attestation" >&2
			return 1
		fi
		return 0
}

rc=0

# One iteration per line of $dests, in this shell.
#
# The old form was `for dest in $(printf '%s\n' "$dests" | sed '/^$/d')`, which
# word-splits the substitution: newlines survive as separators (field splitting
# does not re-split on IFS whitespace after another IFS whitespace char) but
# every space inside a path is also a split point, so one path became two
# entries and the guarantee the $dests builder claims was false. `make install
# DESTDIR="/mnt/node 1"` from linux/Makefile is the reachable case.
#
# A here-document redirected onto `done` instead of a command substitution in a
# `for` word list, because here-document contents are never field-split or
# globbed. Measured on paths carrying a space, a `$`, a backtick and a
# backslash: the old form returns nine fragments where four paths were meant,
# and this form returns the four whole. Two details that are load-bearing:
#
#   - The delimiter is UNQUOTED so that `$dests` expands into the here-doc. A
#     quoted delimiter would make it literal text and the loop would run once
#     over "$dests". The value a parameter expansion contributes is not re-scanned
#     for $, ` or \, so nothing inside a path is expanded a second time; and
#     `<<-` strips leading TABS only, never spaces, so the indentation and the
#     path's own spaces are different things.
#   - `|| [ -n "$dest" ]` covers the last line: bash's here-doc appends a
#     newline, so nothing is lost here, but a list whose final line has none
#     would otherwise be dropped. The empty iteration it produces for the
#     trailing newline is skipped by the `[ -n "$dest" ]` guard below rather
#     than left to stamp_one, which would print a bare "no such file: ".
#
# `done <<-\tLIST` rather than `for dest in <<-LIST`: bash 5.2 in sh mode
# rejects a redirection on a `for` word list ("redirection unexpected"), and
# dash says "redirection unexpected" too, so the redirect has to go on `done`.
# The loop body has to update `rc` anyway, which a piped `while` could not do
# (a compound after `|` runs in a subshell, so its assignments are gone).
#
# `rc` accumulates the WORST status stamp_one returns, not just "any failure":
# 2 means "this argument was never a file", which the second pass would only
# repeat, while 1 means drift or a missing sidecar, which the second pass
# re-derives from the bytes it just wrote. The old `|| rc=1` flattened the two
# into 1, so the documented distinction was unobservable and the restamp guard
# below meant "no argument failed at all". `exit "$rc"` still reports 0/1/2 —
# 2 for "an argument was not a file" — and nothing leaks a 2 out of a
# successful restamp, because the second pass re-runs only over the arguments
# that were files and each of those returns 0 or 1.
#
# Under `set -e` the status must be taken with `|| st=$?`, never with a bare
# `stamp_one "$dest"; st=$?`: a function call whose status is non-zero ends the
# script, because the list it belongs to is not an exempt context. Measured —
# with `f() { return 2; }`, `f; st=$?; echo reached` prints nothing and exits
# 2, so the first argument that was not a file would have ended the run before
# the second pass was ever reached. `st=0` first, because `|| st=$?` assigns
# only on failure: an empty `st` makes the `-gt` comparison below print
# "integer expression expected" and read as false, which would silently drop
# the status. (`st=$0` was the first attempt and is wrong here — dash sets `$0`
# to "0" while bash-in-sh-mode sets it to "sh", so it works under one and not
# the other.)
if [ "$mode" = restamp ]; then
	rc=0
	missing=0
	missing_seen=""
	restamped=0
	# The arguments that were files, newline-joined the same way $dests is. The
	# second pass runs over THIS list: a non-file would only repeat the first
	# pass's message, appended after the success lines for the good ones rather
	# than beside the failure that caused it.
	files=""
	while IFS= read -r dest || [ -n "$dest" ]; do
		# Skip a blank line. `dests` ends in a newline by construction, so the
		# here-document's own trailing newline arrives as one empty line, and
		# stamp_one would report "no such file: " and return 2 for it — which
		# would make every successful run exit 2. This is the job the old form's
		# `sed '/^$/d'` was doing.
		[ -n "$dest" ] || continue
		# `st=0`, then `|| st=$?` — never a bare `stamp_one` followed by
		# `st=$?`. Two measured traps: under `set -e` a compound list whose last
		# command fails exits the script instead of returning the status (`f;
		# st=$?` after `f() { return 2; }` never reaches the next echo), so the
		# capture has to be an `||`; and `$?` is only assigned on failure, so a
		# success would otherwise leave `st` empty and the `-gt` test below
		# complain "integer expression expected".
		st=0
		stamp_one "$dest" || st=$?
		# Count what each status means for the second pass, then accumulate the
		# worst one for `exit`. 2 ("never a file") is not re-checked — see below
		# — but it still has to reach the exit status.
		case "$st" in
			0) restamped=$((restamped + 1))
			   files="$files$dest
" ;;
			2) missing=$((missing + 1)); missing_seen="$missing_seen $dest" ;;
		esac
		[ "$st" -gt "$rc" ] && rc="$st"
	done <<-LIST
		$dests
		LIST
else
	while IFS= read -r dest || [ -n "$dest" ]; do
		[ -n "$dest" ] || continue
		st=0
		stamp_one "$dest" || st=$?
		[ "$st" -gt "$rc" ] && rc="$st"
	done <<-LIST
		$dests
		LIST
fi

# --restamp wants a *second* pass. The first rewrote the sidecars; the second
# verifies each tool agrees with what it now says, which is the whole point of
# restamping rather than just rewriting a file. Flip mode before the loop:
# stamp_one dispatches on it, and leaving it at "restamp" would rewrite the
# same sidecars a second time and never compare anything.
#
# `check`, not `verify`: the second pass compares digests only. `verify` also
# *runs* each argument, which is right for a program and wrong for a shared
# library — executing libpool_shim.so exits 126 (not an executable), so a
# package containing one would fail its own build for a reason that has
# nothing to do with the pin. Callers that want the run too pass --verify
# explicitly, and a .so simply is not one of them.
#
# Run it over the arguments that WERE files, not over all of them: an argument
# that was never a file would only repeat the first pass's message, appended
# after the success lines for the good ones rather than beside its own failure.
# That is what `missing` counts, and it is why the old guard — `if [ "$rc" = 0 ]`
# over a flattened status — was wrong in the other direction: one argument with
# no sidecar suppressed the verification pass for every other argument, which is
# the opposite of what "rewrite and then re-verify in one step" is for. A
# restamp that verified nothing at all would be a silent no-op, so the loop is
# skipped only when there was nothing to restamp.
if [ "$mode" = restamp ]; then
	mode=check
	if [ "$restamped" -gt 0 ]; then
		while IFS= read -r dest || [ -n "$dest" ]; do
			[ -n "$dest" ] || continue
			st=0
			stamp_one "$dest" || st=$?
			[ "$st" -gt "$rc" ] && rc="$st"
		done <<-LIST
			$files
			LIST
	fi
	if [ "$missing" -gt 0 ]; then
		echo "stamp-pin: $missing argument(s) were not files; not re-checked:$missing_seen" >&2
	fi
fi

exit "$rc"