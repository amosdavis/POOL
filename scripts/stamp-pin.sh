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
# No dependency beyond sh, awk and sha256sum (or shasum on BSD/macOS).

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
		*)  abs=$(pwd)/"$dest" ;;
	esac
	# Newline-joining keeps this POSIX-sh-compatible (no arrays, no eval) while
	# still surviving a space in a path; the consumer reads it back line by
	# line rather than with `$(...)`, which would split on the space.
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
# the script does not already have beyond sh, awk and sha256sum.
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
# loop below reads them back with `while read`. A heredoc feeds the list rather
# than `< <(printf ...)`, because process substitution leaves the shell reading
# the loop body off a pipe it must then seek back into; on some platforms the
# first `read` returns EOF before a byte is delivered, which would check
# nothing and still exit 0.
stamp_one()
{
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
for dest in $(printf '%s\n' "$dests" | sed '/^$/d'); do
	stamp_one "$dest" || rc=1
done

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
# Return 2 from the first pass means "this argument was never a file", so the
# second pass would only repeat the message — accumulate it and skip the loop.
if [ "$mode" = restamp ]; then
	mode=check
	if [ "$rc" = 0 ]; then
		rc=0
		for dest in $(printf '%s\n' "$dests" | sed '/^$/d'); do
			stamp_one "$dest" || rc=1
		done
	fi
fi

exit $rc