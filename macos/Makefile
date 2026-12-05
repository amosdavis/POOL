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
LDFLAGS = -L$(OPENSSL_PREFIX)/lib -lssl -lcrypto -lpthread
PREFIX ?= /usr/local
PKG_STAGE ?= pkgstage

.PHONY: all clean install tools pkgstage

# Staged layout consumed by pkgbuild (--root), including the launchd job's
# runtime directories and the --scripts directory holding postinstall.

pkgstage: poold_darwin tools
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

all: poold_darwin tools

poold_darwin: pool_darwin_platform.c pool_darwin_daemon.c ../common/pool_proto.h ../common/pool_platform.h
	$(CC) $(CFLAGS) -o $@ pool_darwin_platform.c pool_darwin_daemon.c $(LDFLAGS)

tools:
	$(MAKE) -C ../bridge CC=$(CC)
	$(MAKE) -C ../vault CC=$(CC)
	$(MAKE) -C ../relay CC=$(CC)

clean:
	rm -f poold_darwin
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
	install -d $(DESTDIR)/var/pool
	install -d $(DESTDIR)/var/log/pool
