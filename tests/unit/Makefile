# Userspace unit tests for the POOL v2 identity, handshake and receive credit
# code in common/.
# Vectors come from tests/vectors/gen-hs2-vectors.mjs (node:crypto).
CC     ?= cc
CFLAGS ?= -O2 -g
# -std=c99 is strict ISO C, which defines no feature-test macro, so <unistd.h>
# withholds readlink() and common/pool_integrity.h's pool_integrity_self_path()
# (added by the security audit) fails to compile under -Werror. The header now
# defines _POSIX_C_SOURCE itself for that reason; -D_POSIX_C_SOURCE here keeps
# the whole test build on the same feature set rather than depending on the
# header being included first. -std=gnu99 would also work, but c99 is the
# stricter statement of what these tests need.
CFLAGS += -std=c99 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -Wno-unused-function -I../../common

# The link flags this build wants. Seven binaries here are gated on -Werror
# above, and CI's gate is `make -C tests/unit check`, yet none of them carried a
# link flag at all: every one of them was linked without -z relro or -z now
# while the shipped binaries got them from dpkg-buildflags. They are test
# artefacts rather than shipped ones, so this is a consistency measure rather
# than a security fix -- but a gate that compiles under -Werror and links under
# no hardening at all is the kind of asymmetry that reads as an oversight, and
# `?=` keeps it overridable.
#
# The two -std=gnu11 targets carry the same flags: on a toolchain whose default
# is gnu17 (gcc >= 15, clang >= 16) -z relro and PIE are already the default, so
# the flags are redundant there and load-bearing on an older one.
#
# Probed rather than assumed, because GNU ld's -z is not universal: MinGW-w64's
# ld does not implement it at all and fails outright with
# "unrecognized option '-z'", which killed the link of all seven binaries below
# and so killed CI's `make -C tests/unit check` on any mingw host. That is a
# regression the hardening flags themselves introduced -- a gate that had run
# before, made unrunnable by a flag added for tidiness.
#
# The probe has to actually LINK, not merely compile: -Wl,-z,relro is accepted
# by the compiler driver and rejected by ld, so a -fsyntax-only or -c probe
# reports "supported" and the link still fails. It writes a real object beside
# it rather than reading /dev/null, because mingw's gcc does not take /dev/null
# as an input file ("no input files"), and it redirects stdin from /dev/null so
# the `echo`-free form is what runs on both hosts. The `$(CC)` here is the
# unexpanded variable, resolved by the shell make runs -- which is the same CC
# the rules below use, so the probe and the build can never disagree.
POOL_HAVE_LD_Z := $(shell $(CC) -Wl,-z,relro -Wl,-z,now \
    -x c - -o $(dir $(lastword $(MAKEFILE_LIST))).ldzprobe </dev/null \
    >/dev/null 2>&1 && echo yes || echo no)
ifeq ($(POOL_HAVE_LD_Z),yes)
LDFLAGS ?= -Wl,-z,relro -Wl,-z,now
else
# No -z on this linker. PIE and RELRO are the default on gcc >= 15 anyway, so
# what is lost is the explicitness rather than the protection; -Werror above
# still makes this a real gate, and a caller can still set LDFLAGS=... to force
# a set this host does accept.
LDFLAGS ?=
endif

COMMON := ../../common/pool_ed25519.c ../../common/pool_ident.c ../../common/pool_hs2.c

# -std=c99 asks glibc for strict C99, which drops the POSIX declarations
# <unistd.h> would otherwise give -- readlink() and getc_unlocked() among
# them. A feature macro has to be in effect before glibc's first header, and
# every translation unit here reaches a libc header before it reaches
# common/pool_integrity.h, so the header is not that place.
#
# -D_DEFAULT_SOURCE restores the whole default feature set, and goes into
# CFLAGS rather than a CPPFLAGS line of its own: the environment already has
# CPPFLAGS set to the empty string, so `CPPFLAGS ?=` adopts "" and
# `CPPFLAGS +=` appends to that -- and make does not re-run the recursive
# assignment, so the flag would silently be dropped from the command line.
# CFLAGS is appended the same way one line above and does reach cc.
CFLAGS += -D_DEFAULT_SOURCE

# pool_ident_sha256 / pool_hs2_hmac / pool_hs2_hkdf are declared by common/ and
# defined by the platform (linux/pool_crypto.c in the module, pool_km_crypto.c in
# the driver). Any test that links pool_hs2.c or pool_ident.c must supply them,
# or the link fails. platform_hooks.c is that one copy; it used to be private to
# test_v2_identity.c, which is why the other two tests did not link.
HOOKS := platform_hooks.c

.PHONY: check clean kstub-syntax

test_credit: test_credit.c ../../common/pool_credit.c ../../common/pool_credit.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ test_credit.c ../../common/pool_credit.c

test_v2_identity: test_v2_identity.c $(COMMON) $(HOOKS) ../vectors/hs2_vectors.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ test_v2_identity.c $(HOOKS) $(COMMON)

# N02's anti-replay window. Self-contained: the window is three fields wide and
# both engines (linux/pool_net.c and windows/driver/pool_km_session.c) keep it
# in-module, so the test carries its own reference model and asserts on the
# bitmap semantics rather than on the string "window".
test_replay: test_replay.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ test_replay.c

# The interception port list's parse (windows/driver/pool_wfp_ports.h), which
# pool.sys runs from DriverEntry. It cannot be tested by loading the driver --
# that wants a signed kernel image -- so this compiles the header the driver
# includes rather than a copy of what is in it. The distinction is the whole
# point: the harness used to carry a byte-for-byte copy of the loop and still
# let a spin bug through, because the loop it copied hung on the first
# comma-bearing element and the harness only printed, so a stall read as "no
# output yet". This one asserts, and its exit status is the result.
#
# Plain $(CFLAGS), no special flags: portable C99 with no WDK types is what
# lets the same file run here, in CI with cc, and under MSVC on a Windows box.
test_wfp_ports: test_wfp_ports.c ../../windows/driver/pool_wfp_ports.h \
                ../../windows/pool_win_ipc.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ test_wfp_ports.c

test_wfp_anyport: test_wfp_anyport.c ../../windows/driver/pool_wfp_verdict.h \
                  ../../common/pool_hs2.h ../../common/pool_proto.h \
                  ../../common/pool_ident.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ test_wfp_anyport.c

# Behavioural test for linux/pool_mlkem.c, POOL's FIPS 203 ML-KEM-768.
#
# Separate flags for two reasons. It links linux/pool_mlkem.c and linux's
# kstub.h, so it needs -std=gnu11 (the stub's container macros use typeof())
# and -include kstub.h; and it is kernel code compiled on a hosted toolchain,
# so -Wno-comment and the unused-* suppressions apply here too. -Werror is
# kept: unlike kstub-syntax this test *is* a gate, and it has real assertions
# rather than a parse.
#
# $(CFLAGS) is passed first because a caller may override it; its -std=c99 is
# then deliberately superseded by the -std=gnu11 that follows.
#
# mlkem768_golden.h holds keygen/encaps/decaps vectors generated from
# PQClean's clean ml-kem-768 implementation. Without them this test could only
# check that the KEM round-trips, which is what let the last seven zeta
# constants and a basemul that applied one twiddle across 128 pairs go
# unnoticed: the transform was self-consistent enough to round-trip in
# principle and wrong in fact.
#
# The core is INCLUDEd rather than linked, for the reason test_tko_verdict.c
# gives for pool_takeover.c: two of the fifteen security findings name an
# internal that is `static` and so unreachable from the entry points --
# pool_poly_tomsg()'s acceptance band (#1) and pool_zetas[]'s construction
# (#6). Compiling the core into the test reaches both without exporting them.
# ../../linux/pool_mlkem.c stays a prerequisite so an edit to it still
# rebuilds this target.
PQC_FLAGS := -std=gnu11 -Wall -Wextra -Werror \
	     -Wno-unused-function -Wno-unused-parameter -Wno-comment \
	     -include kstub.h -I../../linux -Ikstub -I../../common

test_pqc: test_pqc.c ../../linux/pool_mlkem.c mlkem768_golden.h
	$(CC) $(CFLAGS) $(PQC_FLAGS) $(LDFLAGS) -o $@ test_pqc.c

# The takeover path's per-connection verdict (RT-T01/RT-T02, spec
# RUNTIME_INTEGRITY.md section 2.7). pool_tko_verdict() is `static` in a kernel
# translation unit, so this INCLUDES linux/pool_takeover.c rather than copying
# the predicate -- the same distinction that makes test_wfp_ports.c worth
# having over the print-only harness it replaced. It therefore needs the stub's
# kernel API to LINK, not merely to parse: kstub-syntax only proves the unit
# parses, and this needs four symbols no stub defines (tcp_prot, tcpv6_prot,
# pool, pool_ident_loaded), which the test supplies.
#
# -Wno-array-bounds is the one suppression beyond PQC's, and it is a stub
# artefact rather than a question about the code: kstub.h's READ_ONCE/WRITE_ONCE
# take the address of a field through a cast that GCC reads as indexing a
# zero-length array (kstub.h:315,317). -Werror is kept, so everything else the
# stub and the module disagree about still fails the gate.
TKO_FLAGS := -std=gnu11 -Wall -Wextra -Werror \
	     -Wno-unused-function -Wno-unused-parameter -Wno-comment \
	     -Wno-array-bounds \
	     -include kstub.h -I../../linux -Ikstub -I../../common

test_tko_verdict: test_tko_verdict.c ../../linux/pool_takeover.c kstub.h
	$(CC) $(CFLAGS) $(TKO_FLAGS) $(LDFLAGS) -o $@ test_tko_verdict.c

# The per-session telemetry arithmetic: pool_telemetry_update_rtt(),
# pool_telemetry_record_send() and pool_telemetry_record_recv(). Same
# arrangement as test_tko_verdict.c -- linux/pool_telemetry.c is INCLUDEd, not
# linked, so the helpers under test are the real ones rather than a second copy
# of them -- and the same reason: this is a kernel translation unit whose
# symbols no stub provides.
#
# A separate flag variable rather than reusing TKO_FLAGS, on the reading of
# that file's own comment: each test's suppressions belong to that test, so
# a fourth test needing -Wno-something must not widen the set the first two
# are gated on. These are TKO's flags today; TELEM_FLAGS is where a
# telemetry-only suppression goes when one is found.
#
# -Wno-unused-parameter is load-bearing rather than cosmetic here.
# pool_telemetry_record_recv()'s `bytes` argument is genuinely unused -- the
# loss rate counts packets, not bytes -- and the stub build would otherwise
# fail on it under -Werror. The argument is in the signature because the call
# site (linux/pool_net.c:456) has a length to hand.
TELEM_FLAGS := -std=gnu11 -Wall -Wextra -Werror \
	       -Wno-unused-function -Wno-unused-parameter -Wno-comment \
	       -Wno-array-bounds \
	       -include kstub.h -I../../linux -Ikstub -I../../common

test_telemetry: test_telemetry.c ../../linux/pool_telemetry.c kstub.h
	$(CC) $(CFLAGS) $(TELEM_FLAGS) $(LDFLAGS) -o $@ test_telemetry.c

# The journal chain: pool_journal_add() and pool_journal_verify() in
# linux/pool_journal.c. Same arrangement as test_telemetry.c -- the unit is
# INCLUDEd, so the static pool_journal_hash() helper is the real one -- and
# the same reason: kstub.h's crypto API is a no-op (crypto_alloc_shash()
# returns NULL, final() leaves the output untouched) and its kzalloc()
# returns (void *)n, so the test shadows those entry points with a real
# SHA-256 backend over common/pool_integrity.h, exactly as it shadows
# ktime_get_real_ns(). The journal code calls the same names.
JOURNAL_FLAGS := -std=gnu11 -Wall -Wextra -Werror \
	       -Wno-unused-function -Wno-unused-parameter -Wno-comment \
	       -Wno-array-bounds \
	       -include kstub.h -I../../linux -Ikstub -I../../common

test_journal: test_journal.c ../../linux/pool_journal.c kstub.h
	$(CC) $(CFLAGS) $(JOURNAL_FLAGS) $(LDFLAGS) -o $@ test_journal.c

check: test_v2_identity test_credit test_replay test_pqc test_wfp_ports \
       test_wfp_anyport test_tko_verdict test_telemetry test_journal
	./test_v2_identity
	./test_credit
	./test_replay
	./test_pqc
	./test_wfp_ports
	./test_wfp_anyport
	./test_tko_verdict
	./test_telemetry
	./test_journal

# Syntax-check the module's translation units against kstub.h, the approximated
# kernel API in this directory, plus kstub/ as the include root its <linux/*.h>
# and <net/*.h> includes resolve through. There is no kernel header set on a
# hosted toolchain, so this is the only way to compile the module's sources
# where the BDD suite runs.
#
# -include kstub.h is what kstub/linux/kernel.h documents: the stub's
# struct module and friends live in kstub.h and must be parsed before anything
# else.
#
# Deliberately not part of `check`, and not -Werror: the three unit tests above
# are the gate. Two reasons this stays a separate, non-fatal check. (1) It needs
# the stub to track every kernel API linux/ uses, and a drift there is a note
# about the stub rather than a bug in the code under test. (2) -Wno-unused-*
# and -Wno-comment are needed because the stub and the module's own
# stub-shaped helpers (pool_config.c's no-op config callbacks) trip them
# without saying anything about correctness. What this target proves is that
# the sources *parse* against a kernel-shaped API on a hosted toolchain.
#
# The module's own translation units, i.e. linux/Kbuild's pool-y minus the
# common/ objects (those are compiled by the unit tests themselves). The
# userspace tools in linux/ — poolctl.c, pool_test.c, poold.c — are excluded on
# purpose: they include <arpa/inet.h> and <netdb.h>, which on MinGW drag in
# winsock2.h and collide with the stub's own struct in_addr / in6_addr /
# sockaddr. That is a hosted-libc artefact, not a kernel API question, and
# kstub.h's comment at its type block already says the kernel's typedefs win
# over the hosted ones.
KSTUB_DIR := ../../linux
KSTUB_SRC := pool_main.c pool_crypto.c pool_net.c pool_net_raw.c pool_arq.c pool_session.c \
             pool_data.c pool_telemetry.c pool_sysinfo.c pool_journal.c \
             pool_mtu.c pool_config.c pool_discover.c pool_pqc.c pool_mlkem.c \
             pool_tpm.c pool_takeover.c
KSTUB_SRC := $(patsubst %,$(KSTUB_DIR)/%,$(KSTUB_SRC))

# -std=gnu11 rather than the c99 the three unit tests use: the stub's container
# macros expand to typeof(), which c99 does not have, and linux/*.c is kernel
# code to begin with.
kstub-syntax:
	$(CC) -O2 -g -std=gnu11 -Wall -Wextra -Wno-error -Wno-unused-parameter \
	      -Wno-unused-function -Wno-comment -fsyntax-only \
	      -include kstub.h -I../../linux -Ikstub -I../../common $(KSTUB_SRC)

clean:
	rm -f test_v2_identity test_v2_identity.exe test_credit test_credit.exe \
	      test_replay test_replay.exe test_pqc test_pqc.exe \
	      test_wfp_ports test_wfp_ports.exe \
	      test_wfp_anyport test_wfp_anyport.exe \
	      test_tko_verdict test_tko_verdict.exe \
	      test_telemetry test_telemetry.exe \
	      test_journal test_journal.exe platform_hooks.o
