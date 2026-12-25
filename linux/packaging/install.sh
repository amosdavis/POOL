#!/bin/bash
# POOL module installation script
#
# Usage: ./install.sh [--dkms] [--systemd]
#
# Run it from anywhere: every path below resolves against the tree this script
# lives in, not against the caller's working directory. `make -C linux install
# DESTDIR=...` and `bash linux/packaging/install.sh` used to disagree about what
# "poolctl" meant, and the second one failed outright from the repo root with
# "install: cannot stat 'poolctl': No such file or directory". scripts/
# check-architecture.sh and scripts/check-model-consistency.sh already anchor
# themselves this way; this now does too.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# LINUX_DIR, not REPO_ROOT: this script lives in linux/packaging/, so its parent
# is linux/ and its grandparent is the repository root. The variable was called
# REPO_ROOT and pointed one directory short, which is where the pin block below
# went wrong -- it looked for linux/scripts/stamp-pin.sh, a directory that does
# not exist, so the guard was always false and every script-installed tool
# reported pin=ABSENT: the L3-05 symptom this file's own comment claims to have
# fixed. Both names now say what they are, and SCRIPTS_DIR is the only spelling
# of the path the pin script lives at.
LINUX_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${LINUX_DIR}/.." && pwd)"
SCRIPTS_DIR="${REPO_ROOT}/scripts"

PREFIX="${PREFIX:-/usr}"
SYSCONFDIR="${SYSCONFDIR:-/etc}"
SYSTEMD_UNIT_DIR="${SYSTEMD_UNIT_DIR:-/etc/systemd/system}"

install_binaries() {
    echo "Installing POOL binaries..."
    install -D -m 755 "${LINUX_DIR}/poolctl" "${PREFIX}/sbin/poolctl"
    install -D -m 755 "${LINUX_DIR}/pool_test" "${PREFIX}/sbin/pool_test"
    install -D -m 755 "${LINUX_DIR}/poold" "${PREFIX}/sbin/poold"

    if [ -f "${REPO_ROOT}/bridge/pool_bridge" ]; then
        install -D -m 755 "${REPO_ROOT}/bridge/pool_bridge" "${PREFIX}/sbin/pool_bridge"
    fi
    if [ -f "${REPO_ROOT}/bridge/pool_migrate" ]; then
        install -D -m 755 "${REPO_ROOT}/bridge/pool_migrate" "${PREFIX}/sbin/pool_migrate"
    fi
    if [ -f "${REPO_ROOT}/vault/pool_vault" ]; then
        install -D -m 755 "${REPO_ROOT}/vault/pool_vault" "${PREFIX}/sbin/pool_vault"
    fi
    if [ -f "${REPO_ROOT}/relay/pool_relay" ]; then
        install -D -m 755 "${REPO_ROOT}/relay/pool_relay" "${PREFIX}/sbin/pool_relay"
    fi
    # pool_exporter was never installed by this script at all, although
    # debian/rules installs it to /usr/sbin/pool_exporter and pool-exporter.service
    # ExecStarts exactly that path. An operator who installed by script rather
    # than by package got a unit file pointing at a binary that was not there.
    # Guarded like the four above: it is a tools/ file, so a tree without tools/
    # still has to be installable.
    if [ -f "${REPO_ROOT}/tools/pool_exporter.py" ]; then
        install -D -m 755 "${REPO_ROOT}/tools/pool_exporter.py" "${PREFIX}/sbin/pool_exporter"
    fi

    # Created with their modes in the same step: /var/lib/pool holds the node
    # identity's signing key and /var/log/pool holds the daemon's logs, and
    # neither should ever be world-readable -- not even in the window between
    # mkdir and a separate chmod. Same modes as debian/rules installs.
    install -d -m 700 /var/lib/pool /var/log/pool
    # pool_migrate reads ${SYSCONFDIR}/pool/migrate.conf and
    # pool-bridge.service reads ${SYSCONFDIR}/pool/bridge.conf, and nothing
    # else in the tree created the directory: the unit's EnvironmentFile= is
    # `-`-prefixed so a missing file is not fatal, which is exactly how the
    # mistake stayed invisible. Empty directory, owned so a purge can remove
    # it; an operator drops their own files into it.
    install -d -m 755 "${SYSCONFDIR}/pool"

    # /dev/pool's group (60-pool.rules): its members make and drive their
    # own sessions without root. Users are added to it deliberately.
    if ! getent group pool >/dev/null 2>&1; then
        groupadd -r pool 2>/dev/null || addgroup -S pool 2>/dev/null || true
    fi
    install -D -m 644 "${SCRIPT_DIR}/60-pool.rules" /etc/udev/rules.d/60-pool.rules
    if command -v udevadm >/dev/null 2>&1; then
        udevadm control --reload-rules >/dev/null 2>&1 || true
        udevadm trigger --subsystem-match=pool >/dev/null 2>&1 || true
    fi

    # Pin every installed binary to its own digest (RT-U01/L3-05). The Makefiles
    # stamp the same prefix and this script did not, so a tree installed by
    # script had tools that reported pin=ABSENT while the same tree installed by
    # `make install DESTDIR=...` was pinned.
    #
    # Collected into an array rather than piped through `$( ... )` in the
    # argument list: an unquoted command substitution word-splits, and under
    # `set -u` an empty one is also an error on some shells. This keeps the
    # optional tools out of the list when they were never built, and the whole
    # list out when none were.
    #
    #    The arguments are absolute because stamp-pin.sh writes the sidecar beside
    #    the path it is given and re-hashes that same path, so a relative argument
    #    would depend on the caller's working directory too -- the thing the
    #    anchoring above exists to remove.
    #
    #    The guards are why a tree with no scripts/stamp-pin.sh, or no SHA-256 tool,
    #    is still installable: every tool then reports pin=ABSENT rather than
    #    lying. A sidecar that has drifted fails here instead of shipping. See
    #    bridge/Makefile.
    #
    #    And the exporter is not in the list. tools/pool_exporter.py is installed
    #    above but never pinned: it is a script, not an ELF, so the tool that
    #    reads the sidecar at startup (pool_integrity.h, via
    #    GetModuleFileNameA/proc-self-exe) is never this file, and a digest of it
    #    would be checked by nobody.
    pinned=()
    for t in poolctl pool_test poold pool_bridge pool_migrate pool_vault pool_relay; do
        [ -f "${PREFIX}/sbin/${t}" ] && pinned+=("${PREFIX}/sbin/${t}")
    done
    if [ "${#pinned[@]}" -gt 0 ]; then
        # -x on SCRIPTS_DIR, not on the script itself. Under `set -e` a bare
        # `[ -x "${SCRIPTS_DIR}/stamp-pin.sh" ]` in an `if` is exempt, but the
        # `&&` chain at the bottom of this file is not, and an unguarded false
        # test there ends the script -- so the directory form keeps the whole
        # probe inside the if's condition, where the exemption always applies.
        # A missing *script* in a present directory still reaches the else and
        # installs unpinned, which is the same honest answer the Makefiles give.
        if [ -x "${SCRIPTS_DIR}" ]; then
            "${SCRIPTS_DIR}/stamp-pin.sh" "${pinned[@]}"
        else
            echo "stamp-pin: ${SCRIPTS_DIR}/stamp-pin.sh not found; installing unpinned" >&2
        fi
    fi
}

install_systemd() {
    echo "Installing systemd units..."
    install -D -m 644 "${SCRIPT_DIR}/pool-module.service" "${SYSTEMD_UNIT_DIR}/pool-module.service"
    install -D -m 644 "${SCRIPT_DIR}/poold.service" "${SYSTEMD_UNIT_DIR}/poold.service"
    install -D -m 644 "${SCRIPT_DIR}/pool-relay.service" "${SYSTEMD_UNIT_DIR}/pool-relay.service"
    install -D -m 644 "${SCRIPT_DIR}/pool-bridge.service" "${SYSTEMD_UNIT_DIR}/pool-bridge.service"
    # Fifth unit, and the one debian/rules installs alongside the other four
    # (override_dh_install copies linux/packaging/*.service). Its absence was
    # masked by the fact that its own ExecStart path was missing too -- see
    # install_binaries() -- so nothing complained; it was simply never offered.
    if [ -f "${SCRIPT_DIR}/pool-exporter.service" ]; then
        install -D -m 644 "${SCRIPT_DIR}/pool-exporter.service" "${SYSTEMD_UNIT_DIR}/pool-exporter.service"
    fi

    systemctl daemon-reload
    echo "Systemd units installed. Create this node's identity once (the next"
    echo "key file is your recovery key: keep it offline, not on this node):"
    echo "  poolctl identity new --next-out /path/to/offline/pool-next.key"
    echo "Then enable with:"
    echo "  systemctl enable --now pool-module"
    echo "  systemctl enable --now poold"
}

install_dkms() {
    echo "Installing POOL DKMS module..."
    local version
    version=$(grep PACKAGE_VERSION "${SCRIPT_DIR}/dkms.conf" | cut -d'"' -f2)

    local dkms_src="/usr/src/pool-${version}"
    mkdir -p "${dkms_src}"
    # -H on both -r: the source is a path INTO a tree (linux/ and common/), so
    # `cp -r` with a trailing slash would copy the tree's *contents* into the
    # destination directory rather than the directory itself, and dkms would
    # then find no linux/ under build/. -H (dereference command-line symlinks
    # only) is what makes `${LINUX_DIR}` behave as a directory rather than as a
    # link to one, so this is the same `cp -r ../linux ...` it replaces.
    #
    # `2>/dev/null || true` on the common/ copy is load-bearing, not defensive:
    # it is what keeps the `set -e` script alive when common/ is absent, the same
    # reason the two guards at the bottom of the file exist.
    cp -rH "${LINUX_DIR}" "${dkms_src}/"
    cp -rH "${REPO_ROOT}/common" "${dkms_src}/" 2>/dev/null || true
    cp "${SCRIPT_DIR}/dkms.conf" "${dkms_src}/dkms.conf"

    dkms add -m pool -v "${version}"
    dkms build -m pool -v "${version}"
    dkms install -m pool -v "${version}"
    echo "DKMS module installed. Module will auto-rebuild on kernel updates."
}

usage() {
    echo "Usage: $0 [OPTIONS]"
    echo "  --dkms      Install kernel module via DKMS"
    echo "  --systemd   Install systemd service units"
    echo "  --all       Install everything"
    echo "  --help      Show this help"
}

DO_DKMS=0
DO_SYSTEMD=0

for arg in "$@"; do
    case "$arg" in
        --dkms)    DO_DKMS=1 ;;
        --systemd) DO_SYSTEMD=1 ;;
        --all)     DO_DKMS=1; DO_SYSTEMD=1 ;;
        --help)    usage; exit 0 ;;
        *)         echo "Unknown option: $arg"; usage; exit 1 ;;
    esac
done

install_binaries
[ "$DO_DKMS" -eq 1 ] && install_dkms
[ "$DO_SYSTEMD" -eq 1 ] && install_systemd

echo "POOL installation complete."
