# Makefile for POOL Protocol kernel module + userspace tools
#
# Build kernel module:
#   make
#
# Build userspace tools:
#   make tools
#
# Install into a node image:
#   make install DESTDIR=/mnt/node1

KDIR ?= /lib/modules/$(shell uname -r)/build
KVER ?= $(shell uname -r)
PWD := $(CURDIR)
CC ?= gcc
CFLAGS ?= -Wall -Wextra -O2 -fstack-protector-strong -Wformat -Wformat-security -D_FORTIFY_SOURCE=2
# `?=` so debian/rules' dpkg-buildflags reach the link. This Makefile carries
# no LDFLAGS of its own to protect, so there is nothing here for an inherited
# value to replace -- unlike bridge/relay/shim, whose -lpthread/-lm/-ldl are
# load-bearing and therefore reach make as a *command-line* override from
# debian/rules rather than as a `?=` default. See debian/rules.
LDFLAGS ?=
# Escape hatch: POOL_WERROR=0 downgrades the -Werror gate to a warning so a
# downstream tree can build over warnings it does not control.
#
# -Werror is held back on the `tools` target only: pool_takeover.c needs kernel
# headers this repo cannot compile outside Linux, so the gate could not be
# verified here the way bridge/relay/vault/macos could. poolctl.c and
# pool_test.c are verified clean under -Wall -Wextra -Werror. poold.c is NOT a
# kernel translation unit -- its includes are stdio/stdlib/string/fcntl/unistd/
# signal/errno plus pool.h, pool_integrity.h and pool_win_compat.h -- so it is
# gated like the other two: it is the tool that runs as a root daemon, which is
# the one that most needs a warning to be an error.
POOL_WERROR ?= 1
ifeq ($(POOL_WERROR),1)
TOOLS_WERROR := -Werror
endif

# A tree with neither scripts/stamp-pin.sh nor a SHA-256 tool cannot be pinned
# at all, and every tool then reports pin=ABSENT rather than lying. That is
# tolerated. A tree whose sidecar has DRIFTED is not: the leading '-' every
# stamp line used to carry discarded stamp-pin.sh's exit 1 (drift, or a missing
# sidecar) as happily as its exit 2, so `make` on a drifted tree printed the
# drift message and still exited 0. Hence the guards below and no `-`.
#
# Both hash tool names are checked because stamp-pin.sh itself prefers
# sha256sum and falls back to `shasum -a 256`, which is what a Mac has.
#
# Named POOL_HAS_STAMP / POOL_HAS_HASH rather than POOL_STAMP_GUARD /
# POOL_HASH_GUARD, which is what bridge/relay/shim/vault and windows/ use, so
# the two spellings do not read as two different conventions. The `@` here and
# the missing `@` there are deliberate: linux/ is the only one of the six whose
# stamp rule is also reached by `make all`, and echoing the guard's own test on
# every build would be noise.
POOL_HAS_STAMP = @test -x ../scripts/stamp-pin.sh || exit 0
POOL_HAS_HASH  = @command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || exit 0

.PHONY: all clean install tools modules stamp

all: tools modules

modules:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

tools: poolctl pool_test poold stamp

# Node identity (key event log + Ed25519): the same frame-layer sources the
# module links, so the tool and the kernel check identities identically.
IDENT_SRC := ../common/pool_ed25519.c ../common/pool_ident.c

poolctl: poolctl.c pool.h $(IDENT_SRC) ../common/pool_ident.h ../common/pool_ed25519.h
	$(CC) $(CFLAGS) $(TOOLS_WERROR) $(LDFLAGS) -o $@ $^

pool_test: pool_test.c pool.h
	$(CC) $(CFLAGS) $(TOOLS_WERROR) $(LDFLAGS) -o $@ $<

poold: poold.c pool.h
	$(CC) $(CFLAGS) $(TOOLS_WERROR) $(LDFLAGS) -o $@ $<

# Pin the build-tree binaries too, not just the installed ones. See
# bridge/Makefile for the full reasoning; the short version is that the digest
# is the binary's own SHA-256, so it is only knowable after the link, and the
# BDD suite builds with `make -C linux tools` and drives these from the repo.
# Without this, linux/poolctl reports pin=ABSENT and RT-U01 attests nothing.
#
# pool_takeover.c needs kernel headers this repo cannot compile outside Linux,
# so on a non-Linux host `tools` fails before reaching here and the stamp is
# simply not made — which is the correct outcome, not a silent pass.
stamp: poolctl pool_test poold
	$(POOL_HAS_STAMP)
	$(POOL_HAS_HASH)
	../scripts/stamp-pin.sh poolctl pool_test poold

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	rm -f poolctl pool_test poold

install:
ifdef DESTDIR
	# $(KVER) rather than a hardcoded release: the module is built against
	# $(KDIR), which is already $(shell uname -r), so a pinned "6.1.0-42-amd64"
	# here installed pool.ko beside headers that were never used for it on
	# anything but one Debian image. Override with KVER= on a cross-build.
	install -D -m 644 pool.ko $(DESTDIR)/lib/modules/$(KVER)/extra/pool.ko
	install -D -m 755 poolctl $(DESTDIR)/usr/sbin/poolctl
	install -D -m 755 pool_test $(DESTDIR)/usr/sbin/pool_test
	install -D -m 755 poold $(DESTDIR)/usr/sbin/poold
	# Pin each installed binary to its own digest so RT-U01's refusal branch is
	# live in an installed tree rather than pin=ABSENT (L3-05). Stamp after the
	# install, not before: the digest is of the bytes on disk. The guards keep a
	# tree without the script (or without a SHA-256 tool) from failing the whole
	# install -- the tools fall back to pin=ABSENT and say so -- while a sidecar
	# that has drifted is no longer swallowed. See POOL_HAS_STAMP above.
	$(POOL_HAS_STAMP)
	$(POOL_HAS_HASH)
	../scripts/stamp-pin.sh \
		$(DESTDIR)/usr/sbin/poolctl \
		$(DESTDIR)/usr/sbin/pool_test \
		$(DESTDIR)/usr/sbin/poold
else
	$(error DESTDIR is not set. Usage: make install DESTDIR=/mnt/node1)
endif
