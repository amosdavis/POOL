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
CFLAGS ?= -Wall -O2 -fstack-protector-strong -Wformat -Wformat-security -D_FORTIFY_SOURCE=2

.PHONY: all clean install tools modules

all: tools modules

modules:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

tools: poolctl pool_test poold

# Node identity (key event log + Ed25519): the same frame-layer sources the
# module links, so the tool and the kernel check identities identically.
IDENT_SRC := ../common/pool_ed25519.c ../common/pool_ident.c

poolctl: poolctl.c pool.h $(IDENT_SRC) ../common/pool_ident.h ../common/pool_ed25519.h
	$(CC) $(CFLAGS) -o poolctl poolctl.c $(IDENT_SRC)

pool_test: pool_test.c pool.h
	$(CC) $(CFLAGS) -o pool_test pool_test.c

poold: poold.c pool.h
	$(CC) $(CFLAGS) -o poold poold.c

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	rm -f poolctl pool_test poold

install:
ifdef DESTDIR
	install -D -m 644 pool.ko $(DESTDIR)/lib/modules/6.1.0-42-amd64/extra/pool.ko
	install -D -m 755 poolctl $(DESTDIR)/usr/sbin/poolctl
	install -D -m 755 pool_test $(DESTDIR)/usr/sbin/pool_test
	install -D -m 755 poold $(DESTDIR)/usr/sbin/poold
else
	$(error DESTDIR is not set. Usage: make install DESTDIR=/mnt/node1)
endif
