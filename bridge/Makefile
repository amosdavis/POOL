# pool_migrate - Gradual TCP→POOL migration tool

CC ?= gcc
# ?= so debian/rules' dpkg-buildflags (hardening=+all: -pie, -z relro -z now,
# -z defs, ...) survive instead of being shadowed by an assignment here.
CFLAGS ?= -Wall -Wextra -O2 -fstack-protector-strong -Wformat -Wformat-security -D_FORTIFY_SOURCE=2
POOL_WERROR ?= 1
ifeq ($(POOL_WERROR),1)
CFLAGS += -Werror
endif
# `?=` so debian/rules' dpkg-buildflags reach the link, then `+=` for the
# library THIS target needs: with `?=` alone an inherited LDFLAGS would adopt
# the environment's value and leave nothing for -lpthread, and with `=` (as it
# was) the environment's value is discarded whole -- which is how the .deb and
# the macOS .pkg shipped without -z relro -z now -z defs while debian/rules'
# own header claimed hardening=+all reached them. Both orders now compose:
# `+=` appends to an environment-supplied LDFLAGS as well as to an empty one.
LDFLAGS ?=
# Windows keeps Winsock out of libc: building with a mingw compiler (which is
# how the Windows release build builds these two — windows/Makefile links
# ../bridge/pool_bridge.c and ../bridge/pool_migrate.c with -lws2_32) every
# socket call in pool_win_compat.h is an undefined import without it. That is
# the reason `bridge/Makefile` could not produce pool_bridge.exe on a Windows
# host, and therefore why the @bridge scenarios there saw ECONNREFUSED on the
# TCP port the bridge never got to listen on. -lm is a no-op elsewhere.
#
# The condition is the compiler's target triple, not $(OS), because msys/cygwin
# make leaves OS EMPTY: it is a variable cmd.exe defines and the msys runtime
# does not set. `ifeq ($(OS),Windows_NT)` therefore never fired on the host this
# audit ran on, and `make` there produced a pool_bridge that could not link its
# own socket calls -- which is exactly the ECONNREFUSED symptom the comment above
# describes, reintroduced. Asking $(CC) -dumpmachine asks the toolchain that is
# about to do the linking, so the probe and the build cannot disagree, and the
# same test is right on all three shapes a Windows build takes: cmd.exe make
# (OS set), msys make (OS empty, MSYSTEM=MINGW64) and a cross-compiler.
#
# findstring rather than a shell `case` inside $(shell): make's parser swallows a
# nested `case … esac` and hands the fragments to /bin/sh as separate commands,
# which fails with "syntax error near unexpected token". $(filter)/$(findstring)
# are make functions and never reach a shell.
POOL_CC_TARGET := $(shell $(CC) -dumpmachine 2>/dev/null)
ifeq ($(filter Windows_NT,$(OS)),Windows_NT)
POOL_WIN_LINK := 1
else ifneq ($(findstring mingw,$(POOL_CC_TARGET)),)
POOL_WIN_LINK := 1
else ifneq ($(findstring windows,$(POOL_CC_TARGET)),)
POOL_WIN_LINK := 1
else ifneq ($(findstring cygwin,$(POOL_CC_TARGET)),)
POOL_WIN_LINK := 1
endif
ifdef POOL_WIN_LINK
LDFLAGS += -lws2_32 -lm
endif

# stamp-pin.sh needs the script and a SHA-256 tool. Missing either means no pin
# is possible at all, which every tool already reports honestly as pin=ABSENT,
# so both are tolerated — that is what the leading '-' on every stamp line was
# for. A *drifted* sidecar is not tolerable, and the '-' swallowed stamp-pin.sh's
# exit 1 along with its exit 2, so `make` on a drifted tree printed the drift
# and still exited 0. Two guards instead: they exit 0 when the pin cannot be
# attempted, and let a real answer through. shasum is checked as well as
# sha256sum because stamp-pin.sh falls back to it and a Mac has only that.
POOL_STAMP_GUARD = test -x ../scripts/stamp-pin.sh || exit 0
POOL_HASH_GUARD  = command -v sha256sum >/dev/null 2>&1 \
                   || command -v shasum  >/dev/null 2>&1 || exit 0

all: pool_bridge pool_migrate stamp

pool_bridge: pool_bridge.c ../linux/pool.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

pool_migrate: pool_migrate.c ../linux/pool.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# Pin the build-tree binaries too, not just the installed ones.
#
# The digest is the binary's own SHA-256, so it is only knowable after the
# link — which is why every stamp here is post-link and why `install` stamps
# separately (a different path is a different sidecar). Stamping the build
# tree is what makes RT-U01 live for anyone who runs `make` and then runs the
# tool in place, instead of printing pin=ABSENT and attesting nothing. The BDD
# suite does exactly that: it builds with `make -C bridge` and drives
# bridge/pool_bridge from the repo, so without this every scenario that reads
# the tool's attestation sees an unpinned binary.
#
# Two guards, not a `-`: a tree with no script or no SHA-256 tool cannot be
# pinned and the tool then reports pin=ABSENT rather than lying, but a tree
# whose sidecar has drifted must fail rather than print and pass.
stamp: pool_bridge pool_migrate
	$(POOL_STAMP_GUARD)
	$(POOL_HASH_GUARD)
	../scripts/stamp-pin.sh pool_bridge pool_migrate

install: pool_bridge pool_migrate
	install -m 755 pool_bridge /usr/sbin/
	install -m 755 pool_migrate /usr/sbin/
	# Pin each installed binary to their own digests so RT-U01's refusal branch
	# is live in an installed tree rather than pin=ABSENT (L3-05). Stamp after
	# the install, not before: the digest is of the bytes on disk. Same guards as
	# `stamp` above -- tolerance for an unpinable tree, not for a drifted one.
	$(POOL_STAMP_GUARD)
	$(POOL_HASH_GUARD)
	../scripts/stamp-pin.sh /usr/sbin/pool_bridge /usr/sbin/pool_migrate

clean:
	rm -f pool_bridge pool_migrate

.PHONY: all stamp install clean
