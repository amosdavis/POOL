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

# pool_service.exe runs the driver's POOL v2 session engine in user mode
# (POOL_KM_USERMODE: Winsock in place of WSK, Win32 in place of the kernel)
ENGINE_SRCS = driver/pool_km_session.c driver/pool_km_crypto.c driver/pool_km_umsock.c \
              driver/pool_km_flow.c \
              ../common/pool_ed25519.c ../common/pool_ident.c ../common/pool_hs2.c \
              ../common/pool_state.c ../common/pool_credit.c
ENGINE_HDRS = driver/pool_km_internal.h driver/pool_km_um.h driver/pool_ioctl.h \
              pool_win_ipc.h pool_win_crypto.h ../common/pool_proto.h ../common/pool_hs2.h \
              ../common/pool_ident.h ../common/pool_state.h ../common/pool_credit.h
ENGINE_CFLAGS = -DPOOL_KM_USERMODE -D_WIN32_WINNT=0x0A00 -Idriver

.PHONY: all tools clean test-service

all: pool_service.exe $(TOOLS)

tools: $(TOOLS)

pool_service.exe: pool_win_platform.c pool_win_service.c $(ENGINE_SRCS) $(ENGINE_HDRS) ../common/pool_platform.h
	$(CC) $(CFLAGS) $(ENGINE_CFLAGS) -o $@ pool_win_platform.c pool_win_service.c $(ENGINE_SRCS) $(SVC_LDFLAGS)

# Test build only, never shipped: a private pipe its (non-elevated) owner
# may open; see POOL_SVC_TEST_PIPE in pool_win_service.c
test-service: pool_service_test.exe poolctl_test.exe pool_test_test.exe

pool_service_test.exe: pool_win_platform.c pool_win_service.c $(ENGINE_SRCS) $(ENGINE_HDRS) ../common/pool_platform.h
	$(CC) $(CFLAGS) $(ENGINE_CFLAGS) -DPOOL_SVC_TEST_PIPE -o $@ pool_win_platform.c pool_win_service.c $(ENGINE_SRCS) $(SVC_LDFLAGS)

pool_test_test.exe: ../linux/pool_test.c ../linux/pool.h ../common/pool_win_compat.h pool_win_ipc.h driver/pool_ioctl.h
	$(CC) $(CFLAGS) -DPOOL_SVC_TEST_PIPE -o $@ ../linux/pool_test.c $(TOOL_LDFLAGS)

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
	rm -f pool_service.exe pool_service_test.exe poolctl_test.exe pool_test_test.exe $(TOOLS)
