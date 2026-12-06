# pool_vault - Encrypted distributed file vault

CC ?= gcc
# ?= so debian/rules' dpkg-buildflags (hardening=+all: -pie, -z relro -z now,
# -z defs, ...) survive instead of being shadowed by an assignment here.
CFLAGS ?= -Wall -Wextra -O2 -fstack-protector-strong -Wformat -Wformat-security -D_FORTIFY_SOURCE=2
POOL_WERROR ?= 1
ifeq ($(POOL_WERROR),1)
CFLAGS += -Werror
endif
LDFLAGS =

all: pool_vault stamp

pool_vault: pool_vault.c ../linux/pool.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# See bridge/Makefile for why the build tree is stamped as well as the
# installed tree: the BDD suite builds with `make -C vault` and drives
# vault/pool_vault from the repo, so without this its attestation reports
# pin=ABSENT and RT-U01 attests nothing.
stamp: pool_vault
	-../scripts/stamp-pin.sh pool_vault

install: pool_vault
	install -m 755 pool_vault /usr/sbin/
	# Pin the installed binary to its own digest so RT-U01's refusal branch is
	# live in an installed tree rather than pin=ABSENT (L3-05). Stamp after the
	# install, not before: the digest is of the bytes on disk.
	-../scripts/stamp-pin.sh /usr/sbin/pool_vault

clean:
	rm -f pool_vault

.PHONY: all stamp install clean
