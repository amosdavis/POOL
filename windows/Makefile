# POOL Windows Build (MinGW cross-compilation or native MSVC)
#
# Cross-compile from Linux/macOS:
#   make CC=x86_64-w64-mingw32-gcc

CC ?= x86_64-w64-mingw32-gcc
# ?= so a caller (or dpkg-buildflags) can supply the flag set; -I and the
# MinGW stdio define are appended below because they are load-bearing.
CFLAGS ?= -Wall -Wextra -O2 -fstack-protector-strong -Wformat -Wformat-security
CFLAGS += -D__USE_MINGW_ANSI_STDIO=1 -I../common -I../linux -I.
# -Wno-unknown-pragmas: MSVC's `#pragma comment(lib, ...)` is a no-op for gcc
# and otherwise warns on every build.
CFLAGS += -Wno-unknown-pragmas
# -Werror held back: pool_win_service.c pulls in ntddk.h (WDK-only), so the
# gate could not be verified here. Verified with -Wall -Wextra on
# pool_win_platform.c under mingw gcc (clean). POOL_WERROR=1 opts in.
POOL_WERROR ?= 0
ifeq ($(POOL_WERROR),1)
CFLAGS += -Werror
endif

COMMON_LIBS = -lbcrypt -lws2_32 -ladvapi32
# -static: no runtime DLLs beyond Windows' own. With a posix-threads MinGW
# (MSYS2), the __thread variable in pool_win_platform.c would otherwise
# import libwinpthread-1.dll, which a clean Windows install doesn't have.
#
# -lssp/-lssp_nonshared are load-bearing for the same reason: -fstack-protector-
# strong above makes gcc emit __stack_chk_fail/__stack_chk_guard, and linked
# only with -static-libgcc the tools pull in libssp-0.dll — which exists in no
# MSYS2 *package* (only libssp.a/libsspicli.a/libssp_nonshared.a ship), so
# poolctl.exe/pool_bridge.exe/pool_test.exe died at launch with 0xC0000135
# STATUS_DLL_NOT_FOUND. SVC_LDFLAGS was already immune because plain -static
# covers libssp; the tools and thread-bearing targets were not.
# (Note: this MinGW has no -static-libssp driver option, hence the explicit
# -Wl,-Bstatic pair.)
LIBSSP = -Wl,-Bstatic -lssp -lssp_nonshared -Wl,-Bdynamic
SVC_LDFLAGS = -municode -static $(COMMON_LIBS)
TOOL_LDFLAGS = -static-libgcc $(LIBSSP) $(COMMON_LIBS)
THREAD_LDFLAGS = -static-libgcc $(LIBSSP) -Wl,-Bstatic -lpthread -Wl,-Bdynamic $(COMMON_LIBS) -lm

TOOLS = poolctl.exe pool_bridge.exe pool_migrate.exe pool_vault.exe pool_relay.exe pool_test.exe

# pool_service.exe runs the driver's POOL v5 session engine in user mode
# (POOL_KM_USERMODE: Winsock in place of WSK, Win32 in place of the kernel)
#
# ../linux/pool_mlkem.c is the FIPS 203 core: dependency-free by design, so
# both engines run the same arithmetic and the same test vectors.
ENGINE_SRCS = driver/pool_km_session.c driver/pool_km_crypto.c driver/pool_km_umsock.c \
              driver/pool_km_flow.c \
              ../linux/pool_mlkem.c \
              ../common/pool_ed25519.c ../common/pool_ident.c ../common/pool_hs2.c \
              ../common/pool_state.c ../common/pool_credit.c
ENGINE_HDRS = driver/pool_km_internal.h driver/pool_wfp_verdict.h driver/pool_km_um.h driver/pool_ioctl.h \
              pool_win_ipc.h pool_win_crypto.h ../common/pool_proto.h ../common/pool_hs2.h \
              ../common/pool_ident.h ../common/pool_state.h ../common/pool_credit.h \
              ../linux/pool_mlkem.h
ENGINE_CFLAGS = -DPOOL_KM_USERMODE -D_WIN32_WINNT=0x0A00 -Idriver

# Two guards rather than the `-` the stamp lines carried: a tree with no
# scripts/stamp-pin.sh or no SHA-256 tool cannot be pinned and every tool then
# reports pin=ABSENT rather than lying, but a drifted sidecar must fail rather
# than print and pass. Same convention as bridge/Makefile.
POOL_STAMP_GUARD = test -x ../scripts/stamp-pin.sh || exit 0
POOL_HASH_GUARD  = command -v sha256sum >/dev/null 2>&1 \
                   || command -v shasum  >/dev/null 2>&1 || exit 0

# install.ps1 requires both of these beside itself, but nothing in the tree
# produced them: a fresh clone built every .exe and still failed the install
# with "pool_behavioral_number.exe not found next to install.ps1". Neither is
# tracked (no .exe is, and pool_exporter.py lives in tools/), so both need a
# rule rather than a copy.
GO = go

.PHONY: all tools clean test-service test-flow

all: pool_service.exe $(TOOLS) pool_behavioral_number.exe pool_exporter.py stamp

tools: $(TOOLS)

# Go build, statically linked like the C tools so it needs no runtime on the
# target. Deliberately left out of the stamp target: pool_behavioral_number has
# no self-check, so a sidecar it never reads would be inert.
#
# -trimpath and the size-stripping ldflags are here because CI builds this same
# target that way (windows-build.yml: CGO_ENABLED=0, `go build -trimpath
# -ldflags="-s -w"`), and a bare `go build` embeds the build directory in the
# binary -- so `make -C windows` produced a *different* pool_behavioral_number.exe
# from the one the release pipeline produced, from identical sources. That is the
# thing SOURCE_DATE_EPOCH exists to prevent in debian/rules, undone one target
# over. CGO_ENABLED=0 also keeps the cross-build off the host C toolchain.
#
# GO = go, so a caller can override the toolchain (`make GO=go1.22rc1`).
pool_behavioral_number.exe: ../tools/pool_behavioral_number/main.go ../tools/pool_behavioral_number/go.mod
	cd ../tools/pool_behavioral_number && CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" \
	  -o ../../windows/pool_behavioral_number.exe .

# A script, not a binary — the "build" is placing it where install.ps1 looks.
pool_exporter.py: ../tools/pool_exporter.py
	cp ../tools/pool_exporter.py $@

pool_service.exe: pool_win_platform.c pool_win_service.c $(ENGINE_SRCS) $(ENGINE_HDRS) ../common/pool_platform.h
	$(CC) $(CFLAGS) $(ENGINE_CFLAGS) -o $@ pool_win_platform.c pool_win_service.c $(ENGINE_SRCS) $(SVC_LDFLAGS)

# Test build only, never shipped: a private pipe its (non-elevated) owner
# may open; see POOL_SVC_TEST_PIPE in pool_win_service.c
test-service: pool_service_test.exe poolctl_test.exe pool_test_test.exe

pool_service_test.exe: pool_win_platform.c pool_win_service.c $(ENGINE_SRCS) $(ENGINE_HDRS) ../common/pool_platform.h
	$(CC) $(CFLAGS) $(ENGINE_CFLAGS) -DPOOL_SVC_TEST_PIPE -o $@ pool_win_platform.c pool_win_service.c $(ENGINE_SRCS) $(SVC_LDFLAGS)

pool_test_test.exe: ../linux/pool_test.c ../linux/pool.h ../common/pool_win_compat.h pool_win_ipc.h driver/pool_ioctl.h
	$(CC) $(CFLAGS) -DPOOL_SVC_TEST_PIPE -o $@ ../linux/pool_test.c $(TOOL_LDFLAGS)

test_flow_anyport.exe: test_flow_anyport.c $(ENGINE_SRCS) $(ENGINE_HDRS) pool_win_platform.c ../common/pool_platform.h
	$(CC) $(CFLAGS) $(ENGINE_CFLAGS) -o $@ test_flow_anyport.c pool_win_platform.c $(ENGINE_SRCS) -static $(COMMON_LIBS)

test-flow: test_flow_anyport.exe
	./test_flow_anyport.exe

# Test build only, never shipped: v5 traffic-key vectors against the
# Windows crypto (tests/vectors/gen-v5-vectors.mjs, derived from
# linux/pool_crypto.c).
test_v5_vectors.exe: test_v5_vectors.c $(ENGINE_SRCS) $(ENGINE_HDRS) pool_win_platform.c ../tests/vectors/v5_vectors.h
	$(CC) $(CFLAGS) $(ENGINE_CFLAGS) -o $@ test_v5_vectors.c pool_win_platform.c $(ENGINE_SRCS) -static $(COMMON_LIBS)

test-v5: test_v5_vectors.exe
	./test_v5_vectors.exe

poolctl_test.exe: ../linux/poolctl.c ../common/pool_ed25519.c ../common/pool_ident.c ../linux/pool.h ../common/pool_win_compat.h ../common/pool_integrity.h pool_win_ipc.h driver/pool_ioctl.h
	$(CC) $(CFLAGS) -DPOOL_SVC_TEST_PIPE -o $@ ../linux/poolctl.c ../common/pool_ed25519.c ../common/pool_ident.c $(TOOL_LDFLAGS)

poolctl.exe: ../linux/poolctl.c ../common/pool_ed25519.c ../common/pool_ident.c ../linux/pool.h ../common/pool_win_compat.h ../common/pool_integrity.h pool_win_ipc.h driver/pool_ioctl.h
	$(CC) $(CFLAGS) -o $@ ../linux/poolctl.c ../common/pool_ed25519.c ../common/pool_ident.c $(TOOL_LDFLAGS)

pool_bridge.exe: ../bridge/pool_bridge.c ../linux/pool.h ../common/pool_win_compat.h ../common/pool_integrity.h pool_win_ipc.h driver/pool_ioctl.h
	$(CC) $(CFLAGS) -o $@ ../bridge/pool_bridge.c $(THREAD_LDFLAGS)

pool_migrate.exe: ../bridge/pool_migrate.c ../linux/pool.h ../common/pool_win_compat.h pool_win_ipc.h driver/pool_ioctl.h
	$(CC) $(CFLAGS) -o $@ ../bridge/pool_migrate.c $(TOOL_LDFLAGS)

pool_vault.exe: ../vault/pool_vault.c ../linux/pool.h ../common/pool_win_compat.h pool_win_ipc.h driver/pool_ioctl.h
	$(CC) $(CFLAGS) -o $@ ../vault/pool_vault.c $(TOOL_LDFLAGS)

pool_relay.exe: ../relay/pool_relay.c ../linux/pool.h ../common/pool_win_compat.h pool_win_ipc.h driver/pool_ioctl.h
	$(CC) $(CFLAGS) -o $@ ../relay/pool_relay.c $(THREAD_LDFLAGS)

pool_test.exe: ../linux/pool_test.c ../linux/pool.h ../common/pool_win_compat.h pool_win_ipc.h driver/pool_ioctl.h
	$(CC) $(CFLAGS) -o $@ ../linux/pool_test.c $(TOOL_LDFLAGS)

clean:
	rm -f pool_service.exe pool_service_test.exe poolctl_test.exe pool_test_test.exe test_flow_anyport.exe test_v5_vectors.exe $(TOOLS)
	rm -f pool_behavioral_number.exe pool_exporter.py
	rm -f *.exe.sha256

# Pin every shipped tool to its own digest (RT-U01/L3-05), the same way
# bridge/, relay/, vault/, shim/ and linux/'s Makefiles do for the POSIX tree.
#
# This was missing here, and the symptom is the one L3-05 describes: a tool
# prints its hash and proceeds, because there is no pin to compare against.
# pool_service.exe hit it first — install.ps1 runs `pool_service.exe --install`
# and the attestation reported pin=ABSENT, which is honest but means RT-U01's
# refusal branch is dead on Windows.
#
# stamp-pin.sh names the sidecar after the file that exists, so on this tree
# the sidecars are <tool>.exe.sha256 — which is what GetModuleFileNameA hands
# back, and therefore what pool_integrity.h opens. Stamping the argument as
# given would write poolctl.sha256 beside poolctl.exe and be missed.
#
# pool_behavioral_number.exe is a Go build (tools/pool_behavioral_number) with
# no self-check of its own, so it is deliberately absent: a stamp it never
# reads would be inert.
stamp: $(TOOLS) pool_service.exe
	$(POOL_STAMP_GUARD)
	$(POOL_HASH_GUARD)
	../scripts/stamp-pin.sh pool_service.exe $(TOOLS)

.PHONY: stamp
