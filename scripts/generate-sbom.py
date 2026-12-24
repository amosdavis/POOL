#!/usr/bin/env python3
"""
Zero-dependency CycloneDX 1.5 SBOM generator and library integrity verifier
for POOL release builds (linux, windows, macos).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import uuid
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(cmd: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return proc.returncode, proc.stdout, proc.stderr


def build_timestamp() -> str:
    """UTC timestamp for the SBOM metadata, reproducible when SOURCE_DATE_EPOCH is set.

    SOURCE_DATE_EPOCH is the de-facto reproducible-builds convention (used by
    dpkg-buildpackage, coreutils, cmake and the CycloneDX tooling): an integer
    Unix epoch seconds. When it is present two builds of identical inputs emit
    an identical document, so Cosign's attest-blob attests the same bytes each
    run instead of a fresh one. Falls back to wall-clock time when unset.
    """
    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if raw:
        try:
            dt = datetime.datetime.fromtimestamp(int(raw), datetime.timezone.utc)
        except (ValueError, OSError, OverflowError):
            print(
                f"generate-sbom.py: ignoring malformed SOURCE_DATE_EPOCH={raw!r}",
                file=sys.stderr,
            )
        else:
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def bom_serial_number(platform_name: str, version: str, components: list[dict]) -> str:
    """Deterministic urn:uuid for the BOM, derived from the component set.

    uuid4() made every run produce a different serialNumber, so two builds of
    byte-identical inputs still differed. uuid5 over a SHA-256 of the sorted,
    de-duplicated component set plus the platform/version gives a stable,
    collision-free-enough identifier: same inputs -> same UUID.
    """
    digest = hashlib.sha256()
    digest.update(f"{platform_name}\n{version}\n".encode("utf-8"))
    for c in components:
        digest.update(
            json.dumps(c, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        digest.update(b"\n")
    ns = uuid.uuid5(uuid.NAMESPACE_URL, f"pool-sbom:{digest.hexdigest()}")
    return f"urn:uuid:{ns}"


def make_component(
    comp_type: str,
    name: str,
    version: str | None = None,
    purl: str | None = None,
    sha256: str | None = None,
    properties: list[tuple[str, str]] | None = None,
    bom_ref: str | None = None,
) -> dict:
    comp: dict = {
        "type": comp_type,
        "bom-ref": bom_ref or f"{comp_type}:{name}@{version or 'unknown'}",
        "name": name,
    }
    if version:
        comp["version"] = version
    if purl:
        comp["purl"] = purl
    if sha256:
        comp["hashes"] = [{"alg": "SHA-256", "content": sha256}]
    if properties:
        comp["properties"] = [{"name": k, "value": v} for k, v in properties]
    return comp


def _manifest_records(
    data: object,
    source: str,
    key: str,
    required: tuple[str, ...],
) -> list[dict]:
    """Records from a sidecar JSON manifest, validated where they are read.

    Both Windows manifests are written by an earlier CI step and consumed here
    as bare dicts. `data.get(key, [])` tolerates a missing array and
    `rec["name"]` tolerates nothing at all, so a manifest with a typo'd or
    missing key used to surface as a KeyError inside build_bom's dedup
    (`dedup[c["bom-ref"]]`) or its sort key (`c["type"], c["name"].lower()`) —
    a traceback pointing at *this* file for a defect in the JSON, with no
    mention of which manifest, array or element was at fault. Validate at load
    and name all three.

    `required` is deliberately the minimum each consumer actually reads;
    version, purl and hashes stay optional exactly as before, so a manifest
    that omits them still produces the same SBOM. A missing array is still
    treated as empty rather than as an error, for the same reason.

    This is diagnosability, not a security fix: subprocess.run is called with
    list arguments everywhere in this file and every path it touches is either
    repo-relative or read back out of a manifest this script wrote itself, so
    there is no injection or traversal surface for a manifest to open.
    """
    if not isinstance(data, dict):
        raise RuntimeError(
            f"{source}: expected a JSON object at the top level, "
            f"got {type(data).__name__}"
        )
    records = data.get(key, [])
    if not isinstance(records, list):
        raise RuntimeError(
            f"{source}: {key!r} must be a list, got {type(records).__name__}"
        )
    out: list[dict] = []
    for i, rec in enumerate(records):
        if not isinstance(rec, dict):
            raise RuntimeError(f"{source}: {key}[{i}] is not a JSON object")
        for field in required:
            value = rec.get(field)
            if value is None or value == "":
                named = ""
                if isinstance(rec.get("name"), str) and rec["name"]:
                    named = f" (component {rec['name']!r})"
                raise RuntimeError(
                    f"{source}: {key}[{i}] is missing required key {field!r}{named}"
                )
            if not isinstance(value, str):
                raise RuntimeError(
                    f"{source}: {key}[{i}].{field} must be a string, "
                    f"got {type(value).__name__}"
                )
        out.append(rec)
    return out


def build_bom(
    platform_name: str,
    version: str,
    components: list[dict],
    extra_meta_props: list[tuple[str, str]] | None = None,
) -> dict:
    ts = build_timestamp()
    props = [("pool:platform", platform_name)]
    if extra_meta_props:
        props.extend(extra_meta_props)
    dedup: dict[str, dict] = {}
    for c in components:
        dedup[c["bom-ref"]] = c
    sorted_components = sorted(
        dedup.values(), key=lambda c: (c["type"], c["name"].lower(), c.get("version", ""))
    )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": bom_serial_number(platform_name, version, sorted_components),
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": [
                {
                    "vendor": "POOL Protocol Maintainers",
                    "name": "scripts/generate-sbom.py",
                    "version": version,
                }
            ],
            "component": {
                "type": "application",
                "bom-ref": f"pkg:generic/pool-{platform_name}@{version}",
                "name": f"pool-{platform_name}",
                "version": version,
            },
            "properties": [{"name": k, "value": v} for k, v in props],
        },
        "components": sorted_components,
    }


def parse_pe_imports(path: Path) -> list[str]:
    """Extract imported DLL names from a PE32 or PE32+ executable."""
    data = path.read_bytes()
    if len(data) < 64 or data[0:2] != b"MZ":
        return []
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    # Validate the offset before touching it: a hostile PE with e_lfanew past
    # EOF makes the signature slice below come up empty, the != b"PE\x00\x00"
    # guard passes vacuously, and struct.unpack_from at the bad offset raises
    # an uncaught struct.error.
    if e_lfanew == 0 or e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return []

    coff_off = e_lfanew + 4
    num_sections = struct.unpack_from("<H", data, coff_off + 2)[0]
    size_opt = struct.unpack_from("<H", data, coff_off + 16)[0]
    opt_off = coff_off + 20
    if opt_off + size_opt > len(data) or size_opt < 96:
        return []

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x10B:  # PE32
        rva_count_off = opt_off + 92
        data_dir_off = opt_off + 96
    elif magic == 0x20B:  # PE32+
        rva_count_off = opt_off + 108
        data_dir_off = opt_off + 112
    else:
        return []

    num_dirs = struct.unpack_from("<I", data, rva_count_off)[0]
    if num_dirs < 2 or data_dir_off + 16 > opt_off + size_opt:
        return []

    import_rva, import_size = struct.unpack_from("<II", data, data_dir_off + 8)
    if import_rva == 0 or import_size == 0:
        return []

    sec_off = opt_off + size_opt
    sections: list[tuple[int, int, int]] = []
    for i in range(num_sections):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        span = max(vsize, raw_size)
        sections.append((va, span, raw_ptr))

    def rva_to_offset(rva: int) -> int | None:
        for va, span, raw_ptr in sections:
            if va <= rva < va + span:
                off = raw_ptr + (rva - va)
                return off if 0 <= off < len(data) else None
        return None

    desc_off = rva_to_offset(import_rva)
    if desc_off is None:
        return []

    dlls: list[str] = []
    seen: set[str] = set()
    while desc_off + 20 <= len(data):
        fields = struct.unpack_from("<IIIII", data, desc_off)
        if all(v == 0 for v in fields):
            break
        name_rva = fields[3]
        if name_rva != 0:
            name_off = rva_to_offset(name_rva)
            if name_off is not None:
                end = data.find(b"\x00", name_off)
                if end != -1:
                    dll = data[name_off:end].decode("ascii", errors="replace").strip()
                    key = dll.lower()
                    if dll and key not in seen:
                        seen.add(key)
                        dlls.append(dll)
        desc_off += 20
    return dlls


def _path_candidates_usr_merged(path_str: str) -> list[str]:
    resolved = os.path.realpath(path_str)
    candidates: list[str] = []
    for p in (path_str, resolved):
        for cand in (
            p,
            f"/usr{p}" if not p.startswith("/usr/") else p[4:],
        ):
            if cand and cand not in candidates:
                candidates.append(cand)
    return candidates


def _dpkg_lookup_pkg(lib_path: str) -> tuple[str, str, str] | None:
    pkg_name: str | None = None
    for cand in _path_candidates_usr_merged(lib_path):
        rc, out, _ = run_cmd(["dpkg-query", "-S", cand])
        if rc == 0 and out.strip():
            first = out.strip().splitlines()[0]
            if ":" in first:
                left = first.split(": ", 1)[0]
                pkg_name = left.split(",", 1)[0].split(":", 1)[0].strip()
                break
    if not pkg_name:
        return None
    rc, out, _ = run_cmd(
        ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\n", pkg_name]
    )
    if rc != 0 or not out.strip():
        return None
    parts = out.strip().splitlines()[0].split("\t")
    if len(parts) == 3:
        return parts[0], parts[1], parts[2]
    return None


def _verify_dpkg_package(pkg: str) -> list[str]:
    rc, out, err = run_cmd(["dpkg", "--verify", pkg])
    failures: list[str] = []
    if rc == 0:
        return failures
    for line in out.splitlines():
        s = line.strip()
        if not s:
            continue
        # Format: "<status-9-chars> [attr] <path>" or "missing     <path>"
        parts = s.split()
        if len(parts) >= 2 and parts[1] == "c":
            continue
        flags = parts[0]
        if flags.startswith("missing") or "5" in flags:
            failures.append(f"{pkg}: {s}")
    if rc != 0 and not failures and err.strip():
        failures.append(f"{pkg}: dpkg --verify failed ({rc}): {err.strip()}")
    return failures


def collect_linux(version: str, verify: bool) -> dict:
    components: list[dict] = []

    pool_artifacts = [
        ("library", Path("shim/libpool_shim.so")),
        ("application", Path("linux/poolctl")),
        ("application", Path("linux/poold")),
        ("application", Path("linux/pool_test")),
        ("application", Path("bridge/pool_bridge")),
        ("application", Path("bridge/pool_migrate")),
        ("application", Path("relay/pool_relay")),
        ("application", Path("vault/pool_vault")),
        ("application", Path("tools/pool_exporter.py")),
        ("file", Path(f"dist/pool-dkms_{version}-1_all.deb")),
        ("file", Path(f"dist/pool-tools_{version}-1_amd64.deb")),
        ("file", Path(f"dist/pool-{version}-linux-amd64.tar.gz")),
    ]
    ldd_targets = [
        Path("shim/libpool_shim.so"),
        Path("linux/poolctl"),
        Path("linux/poold"),
        Path("linux/pool_test"),
        Path("bridge/pool_bridge"),
        Path("bridge/pool_migrate"),
        Path("relay/pool_relay"),
        Path("vault/pool_vault"),
    ]

    for comp_type, p in pool_artifacts:
        if p.is_file():
            components.append(
                make_component(
                    comp_type,
                    p.name,
                    version=version,
                    purl=f"pkg:generic/{p.name}@{version}",
                    sha256=sha256_file(p),
                    properties=[("pool:path", p.as_posix())],
                    bom_ref=f"pool:{p.as_posix()}@{version}",
                )
            )

    libs_by_real: dict[str, set[str]] = {}
    for target in ldd_targets:
        if not target.is_file():
            continue
        rc, out, _ = run_cmd(["ldd", str(target)])
        if rc != 0:
            continue
        for line in out.splitlines():
            line = line.strip()
            if not line or "not a dynamic executable" in line or line.startswith("linux-vdso"):
                continue
            m = re.search(r"=>\s+(\S+)\s+\(0x", line)
            if m:
                lib_path = m.group(1)
            elif line.startswith("/"):
                lib_path = line.split()[0]
            else:
                continue
            if os.path.isfile(lib_path):
                libs_by_real.setdefault(os.path.realpath(lib_path), set()).add(target.as_posix())

    pkg_meta_cache: dict[str, tuple[str, str, str] | None] = {}
    verified_pkgs: set[str] = set()
    verify_errors: list[str] = []

    for real_lib, used_by in sorted(libs_by_real.items()):
        digest = sha256_file(Path(real_lib))
        if real_lib not in pkg_meta_cache:
            pkg_meta_cache[real_lib] = _dpkg_lookup_pkg(real_lib)
        pkg_info = pkg_meta_cache[real_lib]
        props = [
            ("pool:soname", os.path.basename(real_lib)),
            ("pool:path", real_lib),
            ("pool:linked-by", ",".join(sorted(used_by))),
        ]
        if pkg_info:
            pkg_name, pkg_ver, pkg_arch = pkg_info
            if verify and pkg_name not in verified_pkgs:
                verify_errors.extend(_verify_dpkg_package(pkg_name))
                verified_pkgs.add(pkg_name)
            props.append(("pool:deb-package", f"{pkg_name}={pkg_ver}"))
            props.append(("pool:integrity", "dpkg-verify" if verify else "dpkg-query"))
            purl = f"pkg:deb/ubuntu/{pkg_name}@{pkg_ver}?arch={pkg_arch}"
            comp_name = os.path.basename(real_lib)
            comp_ver = pkg_ver
        else:
            props.append(("pool:integrity", "sha256-only"))
            purl = None
            comp_name = os.path.basename(real_lib)
            comp_ver = "unknown"

        components.append(
            make_component(
                "library",
                comp_name,
                version=comp_ver,
                purl=purl,
                sha256=digest,
                properties=props,
                bom_ref=f"deb-lib:{real_lib}@{comp_ver}",
            )
        )

    if verify_errors:
        raise RuntimeError("Debian library verification failed:\n" + "\n".join(verify_errors))

    return build_bom(
        "linux",
        version,
        components,
        extra_meta_props=[("pool:dpkg-verified-packages", str(len(verified_pkgs)))],
    )


def collect_mingw_libs(verify: bool) -> dict:
    """Resolve statically linked MinGW archives, hash them, and verify owning debs."""
    required_libs = [
        ("libgcc.a", []),
        # libssp is linked statically by every Windows tool (windows/Makefile
        # LIBSSP). If it were absent from the toolchain the link would fail, so
        # listing it here records the archive in the SBOM and pins its hash
        # instead of letting __stack_chk_fail arrive as an unbundled DLL import.
        ("libssp.a", []),
        ("libwinpthread.a", ["libpthread.a"]),
        ("libmingw32.a", []),
        ("libmingwex.a", []),
        ("libmsvcrt.a", []),
    ]
    optional_libs = [
        ("libgcc_eh.a", []),
        ("libmoldname.a", []),
        # Supplied by the same -lssp pair; not every MinGW ships it.
        ("libssp_nonshared.a", []),
    ]

    pkg_meta_cache: dict[str, tuple[str, str, str] | None] = {}
    verified_pkgs: set[str] = set()
    verify_errors: list[str] = []
    seen_real: set[str] = set()
    components: list[dict] = []

    for primary, fallbacks in required_libs + optional_libs:
        is_required = any(req == primary for req, _ in required_libs)
        resolved_path: str | None = None
        for cand_name in [primary] + fallbacks:
            rc, out, _ = run_cmd(["x86_64-w64-mingw32-gcc", f"--print-file-name={cand_name}"])
            cand_out = out.strip()
            if rc == 0 and cand_out and cand_out != cand_name and os.path.isfile(cand_out):
                resolved_path = os.path.realpath(cand_out)
                break
        if not resolved_path:
            if is_required:
                raise RuntimeError(f"Required MinGW static library not found: {primary}")
            continue
        if resolved_path in seen_real:
            continue
        seen_real.add(resolved_path)

        digest = sha256_file(Path(resolved_path))
        if resolved_path not in pkg_meta_cache:
            pkg_meta_cache[resolved_path] = _dpkg_lookup_pkg(resolved_path)
        pkg_info = pkg_meta_cache[resolved_path]
        props = [
            ("pool:archive", os.path.basename(resolved_path)),
            ("pool:path", resolved_path),
            ("pool:linked-by", "windows-mingw-static"),
        ]
        if pkg_info:
            pkg_name, pkg_ver, pkg_arch = pkg_info
            if verify and pkg_name not in verified_pkgs:
                verify_errors.extend(_verify_dpkg_package(pkg_name))
                verified_pkgs.add(pkg_name)
            props.append(("pool:deb-package", f"{pkg_name}={pkg_ver}"))
            props.append(("pool:integrity", "dpkg-verify" if verify else "dpkg-query"))
            purl = f"pkg:deb/ubuntu/{pkg_name}@{pkg_ver}?arch={pkg_arch}"
            comp_ver = pkg_ver
        else:
            if verify:
                verify_errors.append(f"No owning Debian package found for {resolved_path}")
            props.append(("pool:integrity", "sha256-only"))
            purl = None
            comp_ver = "unknown"

        components.append(
            make_component(
                "library",
                os.path.basename(resolved_path),
                version=comp_ver,
                purl=purl,
                sha256=digest,
                properties=props,
                bom_ref=f"mingw-lib:{resolved_path}@{comp_ver}",
            )
        )

    if verify_errors:
        raise RuntimeError("MinGW library verification failed:\n" + "\n".join(verify_errors))

    return {
        "components": components,
        "dpkg_verified_packages": len(verified_pkgs),
    }


def collect_windows(version: str, require_bundled_libs: bool = False) -> dict:
    components: list[dict] = []

    win_exes = [
        Path("windows/pool_service.exe"),
        Path("windows/poolctl.exe"),
        Path("windows/pool_bridge.exe"),
        Path("windows/pool_migrate.exe"),
        Path("windows/pool_vault.exe"),
        Path("windows/pool_relay.exe"),
        Path("windows/pool_test.exe"),
        Path("windows/pool_behavioral_number.exe"),
    ]
    win_driver_sys = Path("windows/driver/pool.sys")
    win_driver_inf = Path("windows/driver/pool.inf")
    win_driver_cer = Path("windows/driver/pool-test.cer")
    win_driver_ps1 = Path("windows/install-driver.ps1")
    candidates = [("application", p) for p in win_exes] + [
        ("application", Path("tools/pool_exporter.py")),
        ("file", win_driver_sys),
        ("file", win_driver_inf),
        ("file", win_driver_cer),
        ("file", win_driver_ps1),
        ("file", Path(f"dist/pool-{version}-windows-amd64.msi")),
        ("file", Path(f"dist/pool-{version}-windows-amd64.zip")),
    ]
    for comp_type, p in candidates:
        if p.is_file():
            components.append(
                make_component(
                    comp_type,
                    p.name,
                    version=version,
                    purl=f"pkg:generic/{p.name}@{version}",
                    sha256=sha256_file(p),
                    properties=[("pool:path", p.as_posix())],
                    bom_ref=f"pool:{p.as_posix()}@{version}",
                )
            )

    found_go_mods: set[str] = set()
    bn_exe = Path("windows/pool_behavioral_number.exe")
    if bn_exe.is_file():
        rc, out, _ = run_cmd(["go", "version", "-m", str(bn_exe)])
        if rc == 0:
            lines = out.splitlines()
            if lines:
                m_go = re.search(r"\b(go\d+\.\d+(?:\.\d+)?)\b", lines[0])
                if m_go:
                    go_ver = m_go.group(1)
                    components.append(
                        make_component(
                            "library",
                            "go-stdlib",
                            version=go_ver,
                            purl=f"pkg:golang/stdlib@{go_ver}",
                            properties=[("pool:integrity", "go-toolchain")],
                            bom_ref=f"golang:stdlib@{go_ver}",
                        )
                    )
            for line in lines:
                m_dep = re.match(r"^\s+dep\s+(\S+)\s+(\S+)\s+(\S+)", line)
                if m_dep:
                    mod_path, mod_ver, h1_hash = m_dep.groups()
                    found_go_mods.add(mod_path)
                    components.append(
                        make_component(
                            "library",
                            mod_path,
                            version=mod_ver,
                            purl=f"pkg:golang/{mod_path}@{mod_ver}",
                            properties=[
                                ("pool:go-h1", h1_hash),
                                ("pool:integrity", "go-mod-verify:sum.golang.org"),
                            ],
                            bom_ref=f"golang:{mod_path}@{mod_ver}",
                        )
                    )

    extra_props: list[tuple[str, str]] = []
    mingw_path = Path("windows/mingw-libs.json")
    mingw_count = 0
    if mingw_path.is_file():
        mingw_data = json.loads(mingw_path.read_text(encoding="utf-8-sig"))
        mingw_comps = _manifest_records(
            mingw_data, str(mingw_path), "components", ("type", "name", "bom-ref")
        )
        components.extend(mingw_comps)
        mingw_count = len(mingw_comps)
        if "dpkg_verified_packages" in mingw_data:
            dpkg_count = mingw_data["dpkg_verified_packages"]
            if not isinstance(dpkg_count, int) or isinstance(dpkg_count, bool):
                raise RuntimeError(
                    f"{mingw_path}: 'dpkg_verified_packages' must be an integer, "
                    f"got {type(dpkg_count).__name__}"
                )
            extra_props.append(("pool:mingw-dpkg-verified-packages", str(dpkg_count)))

    wdk_path = Path("windows/driver/wdk-libs.json")
    wdk_nuget_count = 0
    wdk_lib_count = 0
    if wdk_path.is_file():
        wdk_data = json.loads(wdk_path.read_text(encoding="utf-8-sig"))
        for pkg in _manifest_records(
            wdk_data, str(wdk_path), "nuget_packages", ("name", "version", "sha256")
        ):
            wdk_nuget_count += 1
            components.append(
                make_component(
                    "library",
                    pkg["name"],
                    version=pkg["version"],
                    purl=pkg.get("purl"),
                    sha256=pkg["sha256"],
                    properties=[("pool:integrity", "nuget-sha256-pin")],
                    bom_ref=f"nuget:{pkg['name']}@{pkg['version']}",
                )
            )
        for lib in _manifest_records(
            wdk_data, str(wdk_path), "static_libs", ("name", "sha256", "path")
        ):
            wdk_lib_count += 1
            components.append(
                make_component(
                    "library",
                    lib["name"],
                    purl=f"pkg:generic/wdk-{lib['name'].lower()}",
                    sha256=lib["sha256"],
                    properties=[
                        ("pool:path", lib["path"]),
                        ("pool:linked-by", "pool.sys"),
                        ("pool:integrity", "wdk-static-lib"),
                    ],
                    bom_ref=f"wdk-lib:{lib['name'].lower()}",
                )
            )

    if require_bundled_libs:
        # >=6: libgcc, libwinpthread, libmingw32, libmingwex, libmsvcrt and
        # libssp are all required by collect_mingw_libs, so the SBOM must carry
        # six. The old bound of 5 let libssp drop out unnoticed — the exact
        # archive whose absence made every tool import libssp-0.dll at runtime.
        if mingw_count < 6:
            raise RuntimeError(f"Expected >=6 verified MinGW static libraries in {mingw_path}, got {mingw_count}")
        if wdk_nuget_count < 2 or wdk_lib_count < 7:
            raise RuntimeError(
                f"Expected >=2 WDK NuGet packages and >=7 static libs in {wdk_path}, "
                f"got {wdk_nuget_count} packages / {wdk_lib_count} libs"
            )
        missing_go = {"golang.org/x/crypto", "golang.org/x/sys"} - found_go_mods
        if missing_go:
            raise RuntimeError(f"Missing required Go bundled dependencies in SBOM: {sorted(missing_go)}")

    dll_users: dict[str, tuple[str, set[str]]] = {}
    for exe in win_exes + [win_driver_sys]:
        if not exe.is_file():
            continue
        for dll in parse_pe_imports(exe):
            key = dll.lower()
            canon, users = dll_users.get(key, (dll, set()))
            users.add(exe.name)
            dll_users[key] = (canon, users)

    for key, (dll_name, users) in sorted(dll_users.items()):
        components.append(
            make_component(
                "library",
                dll_name,
                purl=f"pkg:generic/windows-{key}",
                properties=[
                    ("pool:integrity", "pe-import"),
                    ("pool:imported-by", ",".join(sorted(users))),
                ],
                bom_ref=f"win-dll:{key}",
            )
        )

    return build_bom("windows", version, components, extra_meta_props=extra_props or None)


def collect_macos(version: str, require_bundled_libs: bool = False) -> dict:
    components: list[dict] = []
    targets = [
        ("application", Path("macos/poold_darwin")),
        ("application", Path("bridge/pool_bridge")),
        ("application", Path("bridge/pool_migrate")),
        ("application", Path("vault/pool_vault")),
        ("application", Path("relay/pool_relay")),
        ("file", Path(f"pool-{version}.pkg")),
    ]

    for comp_type, p in targets:
        if p.is_file():
            components.append(
                make_component(
                    comp_type,
                    p.name,
                    version=version,
                    purl=f"pkg:generic/{p.name}@{version}",
                    sha256=sha256_file(p),
                    properties=[("pool:path", p.as_posix())],
                    bom_ref=f"pool:{p.as_posix()}@{version}",
                )
            )

    brew_openssl_ver: str | None = None
    rc, brew_out, _ = run_cmd(["brew", "list", "--versions", "openssl@3"])
    if rc == 0 and brew_out.strip():
        parts = brew_out.strip().split()
        if len(parts) >= 2:
            brew_openssl_ver = parts[1]

    dylib_users: dict[str, set[str]] = {}
    for comp_type, target in targets:
        if comp_type != "application" or not target.is_file():
            continue
        rc, out, _ = run_cmd(["otool", "-L", str(target)])
        if rc != 0:
            continue
        lines = out.splitlines()
        for line in lines[1:]:
            s = line.strip()
            if not s:
                continue
            dylib_path = s.split(" (", 1)[0].strip()
            if dylib_path:
                dylib_users.setdefault(dylib_path, set()).add(target.name)

    for dylib_path, users in sorted(dylib_users.items()):
        digest = sha256_file(Path(dylib_path)) if os.path.isfile(dylib_path) else None
        is_openssl = "openssl" in dylib_path.lower() or os.path.basename(dylib_path).startswith(("libcrypto", "libssl"))
        ver = brew_openssl_ver if (is_openssl and brew_openssl_ver) else None
        props = [
            ("pool:path", dylib_path),
            ("pool:linked-by", ",".join(sorted(users))),
            ("pool:integrity", "otool-dylib" if digest else "dyld-shared-cache"),
        ]
        purl = (
            f"pkg:brew/openssl@3@{ver}"
            if (is_openssl and ver)
            else f"pkg:generic/{os.path.basename(dylib_path)}"
        )
        components.append(
            make_component(
                "library",
                os.path.basename(dylib_path),
                version=ver,
                purl=purl,
                sha256=digest,
                properties=props,
                bom_ref=f"macos-dylib:{dylib_path}",
            )
        )

    if require_bundled_libs:
        hashed_libs = {
            c["name"].lower()
            for c in components
            if c["type"] == "library" and c.get("hashes")
        }
        has_crypto = any(n.startswith("libcrypto") for n in hashed_libs)
        has_ssl = any(n.startswith("libssl") for n in hashed_libs)
        if not (has_crypto and has_ssl):
            raise RuntimeError(
                f"Expected hashed OpenSSL libcrypto and libssl in macOS SBOM, found: {sorted(hashed_libs)}"
            )

    return build_bom("macos", version, components)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate POOL CycloneDX 1.5 SBOM.")
    parser.add_argument("platform", choices=["linux", "windows", "macos", "mingw-libs"])
    parser.add_argument("--version", required=False, help="POOL release version (e.g. 2.0.4)")
    parser.add_argument("--out", required=True, help="Output JSON path")
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify system packages owning linked shared/static libraries (linux/mingw-libs: dpkg --verify)",
    )
    parser.add_argument(
        "--require-bundled-libs",
        action="store_true",
        help="Fail if required bundled library manifests or hashes are missing",
    )
    args = parser.parse_args(argv)

    if args.version and not re.fullmatch(r"[0-9A-Za-z.+_-]+", args.version):
        parser.error(
            f"--version must match ^[0-9A-Za-z.+_-]+$ (got {args.version!r})"
        )
    if ".." in Path(args.out).parts:
        parser.error(
            f"--out must not contain '..' path components (got {args.out!r})"
        )

    if args.platform == "mingw-libs":
        bom = collect_mingw_libs(verify=args.verify)
    elif not args.version:
        parser.error(f"--version is required for platform {args.platform}")
    elif args.platform == "linux":
        bom = collect_linux(args.version, verify=args.verify)
    elif args.platform == "windows":
        bom = collect_windows(args.version, require_bundled_libs=args.require_bundled_libs)
    elif args.platform == "macos":
        bom = collect_macos(args.version, require_bundled_libs=args.require_bundled_libs)
    else:
        raise ValueError(f"Unsupported platform: {args.platform}")

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
    print(f"Generated {out_path} ({len(bom['components'])} components)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
