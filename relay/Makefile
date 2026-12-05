# pool_relay - POOL relay daemon with operator incentives

CC ?= gcc
# ?= so debian/rules' dpkg-buildflags (hardening=+all: -pie, -z relro -z now,
# -z defs, ...) survive instead of being shadowed by an assignment here.
CFLAGS ?= -Wall -Wextra -O2 -fstack-protector-strong -Wformat -Wformat-security -D_FORTIFY_SOURCE=2
POOL_WERROR ?= 1
ifeq ($(POOL_WERROR),1)
CFLAGS += -Werror
endif
LDFLAGS = -lm

all: pool_relay

pool_relay: pool_relay.c ../linux/pool.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

install: pool_relay
	install -m 755 pool_relay /usr/sbin/
	# Pin the installed binary to its own digest so RT-U01's refusal branch is
	# live in an installed tree rather than pin=ABSENT (L3-05). Stamp after the
	# install, not before: the digest is of the bytes on disk.
	-../scripts/stamp-pin.sh /usr/sbin/pool_relay
	mkdir -p /var/lib/pool

clean:
	rm -f pool_relay

.PHONY: all install clean
