# POOL macOS/BSD Build
#
# Build poold_darwin daemon + userspace tools for macOS.
# Requires OpenSSL (Homebrew: brew install openssl@3).
#
# Usage:
#   make OPENSSL_PREFIX=$(brew --prefix openssl@3)
#   make install DESTDIR=/usr/local
#   make clean

CC ?= clang
# Mirrors the house flag set used by linux/Makefile and bridge/Makefile so the
# artefact in the release .pkg is hardened like everything else. `?=` keeps it
# overridable from the caller. Only options both Apple clang and gcc accept are
# listed -- no gcc-only flags (see the -Wextra/-Werror note below).
CFLAGS ?= -Wall -Wextra -O2 -fstack-protector-strong -Wformat -Wformat-security
# _FORTIFY_SOURCE=2 is a no-op at -O0 and warns there, so tie it to the
# optimisation level instead of forcing it.
ifeq ($(findstring -O0,$(CFLAGS)),)
CFLAGS += -D_FORTIFY_SOURCE=2
endif
POOL_WERROR ?= 1
ifeq ($(POOL_WERROR),1)
CFLAGS += -Werror
endif
OPENSSL_PREFIX ?= /opt/homebrew/opt/openssl@3
CFLAGS += -I$(OPENSSL_PREFIX)/include -I../common
# See bridge/Makefile: `?=` so a caller's (or dpkg-buildflags') LDFLAGS reach
# the link, `+=` for what THIS target needs. The -L and the three libraries are
# load-bearing (OpenSSL and the daemon's threads), so an inherited LDFLAGS must
# be *added to* rather than replace them -- which `=` did in the other direction
# and `?=` alone would.
LDFLAGS ?=
LDFLAGS += -L$(OPENSSL_PREFIX)/lib -lssl -lcrypto -lpthread
PREFIX ?= /usr/local
PKG_STAGE ?= pkgstage

# A tree with no scripts/stamp-pin.sh or no SHA-256 tool cannot be pinned at
# all, and poold_darwin then reports pin=ABSENT rather than lying; that is
# tolerated. A sidecar that has drifted is not. Same convention as
# bridge/Makefile, which is where the `-` this replaces is explained.
POOL_STAMP_GUARD = test -x ../scripts/stamp-pin.sh || exit 0
POOL_HASH_GUARD  = command -v sha256sum >/dev/null 2>&1 \
                   || command -v shasum  >/dev/null 2>&1 || exit 0

.PHONY: all clean install tools pkgstage stamp

# Staged layout consumed by pkgbuild (--root), including the launchd job's
# runtime directories and the --scripts directory holding postinstall.

pkgstage: stamp tools
	rm -rf $(PKG_STAGE)
	install -d $(PKG_STAGE)/usr/local/sbin
	install -m 755 poold_darwin $(PKG_STAGE)/usr/local/sbin/poold_darwin
	install -m 755 ../bridge/pool_bridge $(PKG_STAGE)/usr/local/sbin/pool_bridge
	install -m 755 ../bridge/pool_migrate $(PKG_STAGE)/usr/local/sbin/pool_migrate
	install -m 755 ../vault/pool_vault $(PKG_STAGE)/usr/local/sbin/pool_vault
	install -m 755 ../relay/pool_relay $(PKG_STAGE)/usr/local/sbin/pool_relay
	install -d $(PKG_STAGE)/Library/LaunchDaemons
	install -m 644 com.pool.protocol.plist $(PKG_STAGE)/Library/LaunchDaemons/com.pool.protocol.plist
	install -d $(PKG_STAGE)/var/pool
	install -d $(PKG_STAGE)/var/log/pool
	install -d $(PKG_STAGE)/Library/Scripts
	install -m 755 postinstall $(PKG_STAGE)/Library/Scripts/postinstall

# Pin poold_darwin in place. This target did not exist: poold_darwin is built
# and staged here and nothing ever stamped it, so on the release .pkg it
# reported pin=ABSENT and RT-U01's refusal branch was dead on macOS -- the same
# L3-05 symptom windows/Makefile and debian/rules were each fixed for.
#
# The three other binaries in the stage come from ../bridge, ../vault and
# ../relay, and each of those Makefiles stamps its own build tree, so their
# sidecars already exist and macos-build.yml only has to copy them across.
#
# This stamps macos/poold_darwin, NOT the staged copy: stamp-pin.sh writes the
# digest of the file it is given and names the sidecar after it, so a staged
# copy needs the digest of *itself*. macos-build.yml therefore re-runs the tool
# over the staged tree (scripts/stamp-pin.sh is the same script either way);
# this target is what makes `make pkgstage` on its own a pinned tree.
#
# `pkgstage` depends on `stamp` for the same reason: `make pkgstage` is the
# default goal of this Makefile (this target is the first one above), so the
# build job's bare `make -C macos` reaches it -- and macos-build.yml's
# sidecar check then demands exactly what `make pkgstage` claims to produce.
stamp: poold_darwin
	$(POOL_STAMP_GUARD)
	$(POOL_HASH_GUARD)
	../scripts/stamp-pin.sh poold_darwin

all: poold_darwin tools stamp

poold_darwin: pool_darwin_platform.c pool_darwin_daemon.c ../common/pool_proto.h ../common/pool_platform.h
	$(CC) $(CFLAGS) -o $@ pool_darwin_platform.c pool_darwin_daemon.c $(LDFLAGS)

tools:
	$(MAKE) -C ../bridge CC=$(CC)
	$(MAKE) -C ../vault CC=$(CC)
	$(MAKE) -C ../relay CC=$(CC)

clean:
	rm -f poold_darwin poold_darwin.sha256
	rm -rf $(PKG_STAGE)
	$(MAKE) -C ../bridge clean
	$(MAKE) -C ../vault clean
	$(MAKE) -C ../relay clean

install: poold_darwin tools
	install -d $(DESTDIR)$(PREFIX)/sbin
	install -m 755 poold_darwin $(DESTDIR)$(PREFIX)/sbin/poold_darwin
	install -m 755 ../bridge/pool_bridge $(DESTDIR)$(PREFIX)/sbin/pool_bridge
	install -m 755 ../bridge/pool_migrate $(DESTDIR)$(PREFIX)/sbin/pool_migrate
	install -m 755 ../vault/pool_vault $(DESTDIR)$(PREFIX)/sbin/pool_vault
	install -m 755 ../relay/pool_relay $(DESTDIR)$(PREFIX)/sbin/pool_relay
	install -d $(DESTDIR)/Library/LaunchDaemons
	install -m 644 com.pool.protocol.plist $(DESTDIR)/Library/LaunchDaemons/com.pool.protocol.plist
	# The launchd job cannot start without these: the plist sets
	# WorkingDirectory=/var/pool and writes its logs to /var/log/pool, and
	# launchd retries a job that fails to exec forever (RunAtLoad +
	# KeepAlive.SuccessfulExit=false). postinstall does the same for the .pkg.
	#
	# Explicit modes: /var/pool holds this node's identity (the signing key is
	# written 0600 inside it) and /var/log/pool holds the daemon's log, so
	# neither should ever be world-readable. debian/rules, linux/packaging/
	# install.sh and macos/postinstall all install these same two at 0700; the
	# mode is set in the same `install -d` rather than by a separate chmod so
	# there is no window between creating the directory and securing it.
	install -d -m 700 $(DESTDIR)/var/pool
	install -d -m 700 $(DESTDIR)/var/log/pool
	# /var/lib/pool is the third runtime directory, and this target was the only
	# one of the four installers that never made it -- which broke three of the
	# five binaries installed above rather than any mode: poolctl's identity
	# defaults to /var/lib/pool/identity (POOL_IDENT_FILE_DEFAULT, linux/poolctl.c:395),
	# pool_relay's state to /var/lib/pool/relay_state.dat (RELAY_STATE_FILE,
	# relay/pool_relay.c:59, and :177 says outright that fopen() does not create
	# parents), and pool_vault writes /var/lib/pool/vault/ (pool_vault.8, FILES).
	# The shipped man page documents the state file, so the .pkg was carrying a
	# relay whose state write could not succeed. debian/rules:181 and
	# linux/packaging/install.sh:45 both create it at 0700; this target was the
	# odd one out.
	#
	# /etc/pool is where pool_migrate reads its config (MIGRATE_CONF,
	# bridge/pool_migrate.c:32) and where pool-bridge.service looks for its
	# EnvironmentFile (pool-bridge.service:10). Nothing created it here either.
	# Both `make install` and install.sh create it at 0755 -- an empty directory
	# an operator fills in, not a secret -- and an operator who never writes
	# either file is not the failure, which is why the EnvironmentFile= prefix is
	# `-` and the omission stayed invisible.
	install -d -m 700 $(DESTDIR)/var/lib/pool
	install -d -m 755 $(DESTDIR)/etc/pool
	# Pin the staged copies. Each is a separate file at a separate path and
	# poold_darwin reads <binary>.sha256 beside the file it is running, so each
	# needs its own sidecar; `stamp` above covers only macos/poold_darwin. The
	# guards are why this does not fail a tree with no stamp-pin.sh: an
	# unpinned tool reports pin=ABSENT rather than lying.
	$(POOL_STAMP_GUARD)
	$(POOL_HASH_GUARD)
	../scripts/stamp-pin.sh \
		$(DESTDIR)$(PREFIX)/sbin/poold_darwin \
		$(DESTDIR)$(PREFIX)/sbin/pool_bridge \
		$(DESTDIR)$(PREFIX)/sbin/pool_migrate \
		$(DESTDIR)$(PREFIX)/sbin/pool_vault \
		$(DESTDIR)$(PREFIX)/sbin/pool_relay
