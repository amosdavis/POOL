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
PWD := $(CURDIR)
CC ?= gcc
CFLAGS ?= -Wall -Wextra -O2 -fstack-protector-strong -Wformat -Wformat-security -D_FORTIFY_SOURCE=2
# Escape hatch: POOL_WERROR=0 downgrades the -Werror gate to a warning so a
# downstream tree can build over warnings it does not control.
#
# -Werror is held back on the `tools` target only: poold.c and pool_takeover.c
# need kernel headers this repo cannot compile outside Linux, so the gate could
# not be verified here the way bridge/relay/vault/macos could. Verified with
# gcc -Wall -Wextra -Werror on poolctl.c and pool_test.c (clean).
POOL_WERROR ?= 1
ifeq ($(POOL_WERROR),1)
TOOLS_WERROR := -Werror
endif

.PHONY: all clean install tools modules stamp

all: tools modules

modules:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

tools: poolctl pool_test poold stamp

# Node identity (key event log + Ed25519): the same frame-layer sources the
# module links, so the tool and the kernel check identities identically.
IDENT_SRC := ../common/pool_ed25519.c ../common/pool_ident.c

poolctl: poolctl.c pool.h $(IDENT_SRC) ../common/pool_ident.h ../common/pool_ed25519.h
	$(CC) $(CFLAGS) $(TOOLS_WERROR) -o poolctl poolctl.c $(IDENT_SRC)

pool_test: pool_test.c pool.h
	$(CC) $(CFLAGS) $(TOOLS_WERROR) -o pool_test pool_test.c

poold: poold.c pool.h
	$(CC) $(CFLAGS) -o poold poold.c

# Pin the build-tree binaries too, not just the installed ones. See
# bridge/Makefile for the full reasoning; the short version is that the digest
# is the binary's own SHA-256, so it is only knowable after the link, and the
# BDD suite builds with `make -C linux tools` and drives these from the repo.
# Without this, linux/poolctl reports pin=ABSENT and RT-U01 attests nothing.
#
# poold.c and pool_takeover.c need kernel headers this repo cannot compile
# outside Linux, so on a non-Linux host `tools` fails before reaching here and
# the stamp is simply not made — which is the correct outcome, not a silent
# pass.
stamp: poolctl pool_test poold
	-../scripts/stamp-pin.sh poolctl pool_test poold

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	rm -f poolctl pool_test poold

install:
ifdef DESTDIR
	install -D -m 644 pool.ko $(DESTDIR)/lib/modules/6.1.0-42-amd64/extra/pool.ko
	install -D -m 755 poolctl $(DESTDIR)/usr/sbin/poolctl
	install -D -m 755 pool_test $(DESTDIR)/usr/sbin/pool_test
	install -D -m 755 poold $(DESTDIR)/usr/sbin/poold
	# Pin each installed binary to its own digest so RT-U01's refusal branch is
	# live in an installed tree rather than pin=ABSENT (L3-05). Stamp after the
	# install, not before: the digest is of the bytes on disk. The leading '-'
	# keeps a tree without the script (or without sha256sum) from failing the
	# whole install; the tools fall back to pin=ABSENT and say so.
	-../scripts/stamp-pin.sh \
		$(DESTDIR)/usr/sbin/poolctl \
		$(DESTDIR)/usr/sbin/pool_test \
		$(DESTDIR)/usr/sbin/poold
else
	$(error DESTDIR is not set. Usage: make install DESTDIR=/mnt/node1)
endif
