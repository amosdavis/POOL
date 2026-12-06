# pool_migrate - Gradual TCP→POOL migration tool

CC ?= gcc
# ?= so debian/rules' dpkg-buildflags (hardening=+all: -pie, -z relro -z now,
# -z defs, ...) survive instead of being shadowed by an assignment here.
CFLAGS ?= -Wall -Wextra -O2 -fstack-protector-strong -Wformat -Wformat-security -D_FORTIFY_SOURCE=2
POOL_WERROR ?= 1
ifeq ($(POOL_WERROR),1)
CFLAGS += -Werror
endif
LDFLAGS = -lpthread
# Windows keeps Winsock out of libc: building with a mingw compiler (which is
# how the Windows release build builds these two — windows/Makefile links
# ../bridge/pool_bridge.c and ../bridge/pool_migrate.c with -lws2_32) every
# socket call in pool_win_compat.h is an undefined import without it. That is
# the reason `bridge/Makefile` could not produce pool_bridge.exe on a Windows
# host, and therefore why the @bridge scenarios there saw ECONNREFUSED on the
# TCP port the bridge never got to listen on. -lm is a no-op elsewhere.
ifeq ($(OS),Windows_NT)
LDFLAGS += -lws2_32 -lm
endif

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
# The leading '-' keeps a tree without the script (or without sha256sum) from
# failing the build; the tool then reports pin=ABSENT rather than lying.
stamp: pool_bridge pool_migrate
	-../scripts/stamp-pin.sh pool_bridge pool_migrate

install: pool_bridge pool_migrate
	install -m 755 pool_bridge /usr/sbin/
	install -m 755 pool_migrate /usr/sbin/
	# Pin the installed binaries to their own digests so RT-U01's refusal branch
	# is live in an installed tree rather than pin=ABSENT (L3-05). Stamp after
	# the install, not before: the digest is of the bytes on disk.
	-../scripts/stamp-pin.sh /usr/sbin/pool_bridge /usr/sbin/pool_migrate

clean:
	rm -f pool_bridge pool_migrate

.PHONY: all stamp install clean
