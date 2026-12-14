# pool_relay - POOL relay daemon with operator incentives

CC ?= gcc
# ?= so debian/rules' dpkg-buildflags (hardening=+all: -pie, -z relro -z now,
# -z defs, ...) survive instead of being shadowed by an assignment here.
CFLAGS ?= -Wall -Wextra -O2 -fstack-protector-strong -Wformat -Wformat-security -D_FORTIFY_SOURCE=2
POOL_WERROR ?= 1
ifeq ($(POOL_WERROR),1)
CFLAGS += -Werror
endif
# See bridge/Makefile: `?=` so debian/rules' dpkg-buildflags reach the link,
# `+=` for the library this target needs. With `=` (as it was) the environment's
# LDFLAGS was discarded whole, which is how the .deb shipped pool_relay without
# -z relro -z now -z defs.
LDFLAGS ?=
LDFLAGS += -lm
# Windows keeps Winsock out of libc, exactly as bridge/Makefile documents:
# pool_relay.c's every socket call is an undefined import under a mingw
# compiler unless -lws2_32 is on the link, and `make -C relay` is how the
# BDD suite builds the tool it drives (`.github/workflows/behavioural-tests.yml`
# loops over linux/bridge/relay/vault/shim, and tests.yml names relay). This
# target had no such conditional while its sibling did, which is why relay was
# the one tool of the five that could not be linked here at all. -lm is a
# no-op elsewhere and stays outside the conditional so the link line is the
# same on both platforms.
#
# The condition is the compiler's target triple, not $(OS), for the reason
# bridge/Makefile now documents at length: msys/cygwin make leaves OS EMPTY, so
# `ifeq ($(OS),Windows_NT)` never fired on this audit's host and the guard this
# audit added to relay was dead on arrival there. Same $(filter)/$(findstring)
# form as bridge/Makefile -- a shell `case` inside $(shell) is swallowed by
# make's parser.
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

all: pool_relay stamp

pool_relay: pool_relay.c ../linux/pool.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# See bridge/Makefile for why the build tree is stamped as well as the
# installed tree: the BDD suite builds with `make -C relay` and drives
# relay/pool_relay from the repo, so without this its attestation reports
# pin=ABSENT and RT-U01 attests nothing.
stamp: pool_relay
	$(POOL_STAMP_GUARD)
	$(POOL_HASH_GUARD)
	../scripts/stamp-pin.sh pool_relay

install: pool_relay
	install -m 755 pool_relay /usr/sbin/
	# Pin the installed binary to its own digest so RT-U01's refusal branch is
	# live in an installed tree rather than pin=ABSENT (L3-05). Stamp after the
	# install, not before: the digest is of the bytes on disk.
	$(POOL_STAMP_GUARD)
	$(POOL_HASH_GUARD)
	../scripts/stamp-pin.sh /usr/sbin/pool_relay
	mkdir -p /var/lib/pool

clean:
	rm -f pool_relay

.PHONY: all stamp install clean
