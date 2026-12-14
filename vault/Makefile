# pool_vault - Encrypted distributed file vault

CC ?= gcc
# ?= so debian/rules' dpkg-buildflags (hardening=+all: -pie, -z relro -z now,
# -z defs, ...) survive instead of being shadowed by an assignment here.
CFLAGS ?= -Wall -Wextra -O2 -fstack-protector-strong -Wformat -Wformat-security -D_FORTIFY_SOURCE=2
POOL_WERROR ?= 1
ifeq ($(POOL_WERROR),1)
CFLAGS += -Werror
endif
# See bridge/Makefile: `?=` so debian/rules' dpkg-buildflags reach the link.
# This target needs no libraries of its own, so there is nothing for an
# inherited value to append -- but there was nothing here to protect either,
# and `LDFLAGS =` (empty, as it was) still discarded the environment's value
# whole, which is how the .deb shipped pool_vault without -z relro -z now.
LDFLAGS ?=
# Windows keeps Winsock out of libc, exactly as bridge/Makefile documents:
# pool_vault.c's every socket call is an undefined import under a mingw compiler
# unless -lws2_32 is on the link, and `make -C vault` is how the BDD suite builds
# the tool it drives (behavioural-tests.yml loops over linux/bridge/relay/vault/
# shim, and tests.yml names vault). This target had no such conditional while
# its two siblings did, so vault was one of two tools that could not be linked
# here at all. It needs no library on POSIX, which is why this is the whole
# conditional rather than a `+=` on top of something.
#
# The condition is the compiler's target triple, not $(OS), for the reason
# bridge/Makefile documents at length: msys/cygwin make leaves OS EMPTY, so
# `ifeq ($(OS),Windows_NT)` never fired on this audit's host and the guard --
# added to all three tools in this same pass -- was dead on arrival in the one
# place it was added to fix a real link failure. Same $(filter)/$(findstring)
# form as bridge/Makefile; a shell `case` inside $(shell) is swallowed by make's
# parser and fails with "syntax error near unexpected token".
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
LDFLAGS += -lws2_32
endif
# Two guards rather than the `-` every stamp line carried: a tree with no
# scripts/stamp-pin.sh or no SHA-256 tool cannot be pinned and the tool then
# reports pin=ABSENT rather than lying, but a drifted sidecar must fail rather
# than print and pass. See bridge/Makefile.
POOL_STAMP_GUARD = test -x ../scripts/stamp-pin.sh || exit 0
POOL_HASH_GUARD  = command -v sha256sum >/dev/null 2>&1 \
                   || command -v shasum  >/dev/null 2>&1 || exit 0

all: pool_vault stamp

pool_vault: pool_vault.c ../linux/pool.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# See bridge/Makefile for why the build tree is stamped as well as the
# installed tree: the BDD suite builds with `make -C vault` and drives
# vault/pool_vault from the repo, so without this its attestation reports
# pin=ABSENT and RT-U01 attests nothing.
stamp: pool_vault
	$(POOL_STAMP_GUARD)
	$(POOL_HASH_GUARD)
	../scripts/stamp-pin.sh pool_vault

install: pool_vault
	install -m 755 pool_vault /usr/sbin/
	# Pin the installed binary to its own digest so RT-U01's refusal branch is
	# live in an installed tree rather than pin=ABSENT (L3-05). Stamp after the
	# install, not before: the digest is of the bytes on disk.
	$(POOL_STAMP_GUARD)
	$(POOL_HASH_GUARD)
	../scripts/stamp-pin.sh /usr/sbin/pool_vault

clean:
	rm -f pool_vault

.PHONY: all stamp install clean
