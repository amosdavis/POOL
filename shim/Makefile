# POOL Socket Shim — Transparent POSIX Compatibility Layer

CC ?= gcc
# ?= so debian/rules' dpkg-buildflags (hardening=+all: -pie, -z relro -z now,
# -z defs, ...) survive instead of being shadowed by an assignment here.
CFLAGS ?= -Wall -Wextra -O2 -fstack-protector-strong -Wformat -Wformat-security -D_FORTIFY_SOURCE=2
POOL_WERROR ?= 1
ifeq ($(POOL_WERROR),1)
CFLAGS += -Werror
endif
# Flags this Makefile genuinely needs on top of the caller's set. -fPIC and
# -shared are load-bearing: this target produces libpool_shim.so for
# LD_PRELOAD, so they must survive a caller-supplied CFLAGS.
CFLAGS += -fPIC -shared
# -Wunused-result is off for this target only: the shim interposes
# read/write/send/recv/setsockopt/shutdown and re-exports the libc
# prototypes, so the compiler flags the shim's own forwarding calls as
# dropped results. Verified clean under -Wall -Wextra -Werror with it off.
CFLAGS += -Wno-unused-result
# See bridge/Makefile: `?=` so debian/rules' dpkg-buildflags reach the link,
# `+=` for the libraries this target needs. -ldl and -lpthread are load-bearing
# here (dlsym/dladdr for the LD_PRELOAD interposition), so they must survive a
# caller-supplied LDFLAGS rather than be replaced by it -- which is why this is
# `?=` then `+=` and not `?=` alone.
LDFLAGS ?=
LDFLAGS += -ldl -lpthread
# Two guards rather than the `-` every stamp line carried: a tree with no
# scripts/stamp-pin.sh or no SHA-256 tool cannot be pinned and the shim then
# reports pin=ABSENT rather than lying, but a drifted sidecar must fail rather
# than print and pass. See bridge/Makefile.
POOL_STAMP_GUARD = test -x ../scripts/stamp-pin.sh || exit 0
POOL_HASH_GUARD  = command -v sha256sum >/dev/null 2>&1 \
                   || command -v shasum  >/dev/null 2>&1 || exit 0

all: libpool_shim.so stamp

libpool_shim.so: pool_shim.c ../linux/pool.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# See bridge/Makefile for why the build tree is stamped as well as the
# installed tree. dladdr resolves the .so's real path, so the sidecar is found
# beside whichever copy is loaded — including the one an LD_PRELOAD from the
# repo would name.
stamp: libpool_shim.so
	$(POOL_STAMP_GUARD)
	$(POOL_HASH_GUARD)
	../scripts/stamp-pin.sh libpool_shim.so

install: libpool_shim.so
	install -m 755 libpool_shim.so /usr/lib/
	# Pin the installed object to its own digest so the shim's RT-U03 abort is
	# reachable in an installed tree rather than pin=ABSENT (L3-05). Stamp after
	# the install, not before: the digest is of the bytes on disk. dladdr
	# resolves the .so's real path, so the sidecar is found beside it.
	$(POOL_STAMP_GUARD)
	$(POOL_HASH_GUARD)
	../scripts/stamp-pin.sh /usr/lib/libpool_shim.so
	@echo "Installed. Usage: LD_PRELOAD=/usr/lib/libpool_shim.so <command>"

clean:
	rm -f libpool_shim.so

.PHONY: all stamp install clean
