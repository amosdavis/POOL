# Userspace unit tests for the POOL v2 identity, handshake and receive credit
# code in common/.
# Vectors come from tests/vectors/gen-hs2-vectors.mjs (node:crypto).
CC     ?= cc
CFLAGS ?= -O2 -g
CFLAGS += -std=c99 -Wall -Wextra -Werror -Wno-unused-function -I../../common

COMMON := ../../common/pool_ed25519.c ../../common/pool_ident.c ../../common/pool_hs2.c

.PHONY: check clean

test_credit: test_credit.c ../../common/pool_credit.c ../../common/pool_credit.h
	$(CC) $(CFLAGS) -o $@ test_credit.c ../../common/pool_credit.c

test_v2_identity: test_v2_identity.c $(COMMON) ../vectors/hs2_vectors.h
	$(CC) $(CFLAGS) -o $@ test_v2_identity.c $(COMMON)

check: test_v2_identity test_credit
	./test_v2_identity
	./test_credit

clean:
	rm -f test_v2_identity test_v2_identity.exe test_credit test_credit.exe
