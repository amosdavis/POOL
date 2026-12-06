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

all: pool_bridge pool_migrate

pool_bridge: pool_bridge.c ../linux/pool.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

pool_migrate: pool_migrate.c ../linux/pool.h
	$(CC) $(CFLAGS) -o $@ $<

install: pool_bridge pool_migrate
	install -m 755 pool_bridge /usr/sbin/
	install -m 755 pool_migrate /usr/sbin/
	# Pin the installed binaries to their own digests so RT-U01's refusal branch
	# is live in an installed tree rather than pin=ABSENT (L3-05). Stamp after
	# the install, not before: the digest is of the bytes on disk.
	-../scripts/stamp-pin.sh /usr/sbin/pool_bridge /usr/sbin/pool_migrate

clean:
	rm -f pool_bridge pool_migrate

.PHONY: all install clean
