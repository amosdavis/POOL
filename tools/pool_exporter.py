#!/usr/bin/env python3
"""
pool_exporter.py — Prometheus exporter for POOL metrics.

Reads POOL kernel module telemetry from /proc/pool/sessions and
/proc/pool/telemetry, then exposes it as Prometheus-compatible metrics
on an HTTP endpoint (default :9258/metrics).

Usage:
    python3 pool_exporter.py [--port 9258] [--interval 5] [--address 127.0.0.1]
    python3 pool_exporter.py --self-test
"""

import argparse
import http.server
import os
import sys
import threading
import time

# Not 9254: a POOL listener on TCP binds a real TCP port for its service, and
# 9254 is pool_relay's (9253 the node's), so the exporter's HTTP socket and a
# relay on the same host would want the same port.
DEFAULT_PORT = 9258
DEFAULT_INTERVAL = 5
# Port is parsed as a plain int, so argparse alone accepts any integer and
# defers every bad one to socket.bind(): --port 70000 dies with a raw
# OverflowError traceback, --port 0 silently takes an ephemeral port that
# scrapers pointed at 9258 never find, and a busy port only surfaces as a
# server_bind traceback after the collector thread has already started.
# Reject the whole invalid range up front instead.
PORT_MIN = 1
PORT_MAX = 65535
# The collector thread does time.sleep(interval) every cycle, so the interval
# must be a positive integer: 0 would spin a wake-collect-sleep(0) loop as
# fast as the CPU allows, and a negative value raises ValueError inside the
# daemon thread, killing collection while the HTTP server keeps serving
# stale (or never-collected) metrics with no error visible to the operator.
MIN_INTERVAL = 1
# An unbounded --interval is accepted by argparse (type=int) but silently
# stops the collector from doing anything useful: a 2**62-second interval is
# an effective "never collect again", and the HTTP server keeps serving the
# first collection forever. Cap it at 24 hours, which covers every sane
# monitoring cadence an operator would plausibly set.
MAX_INTERVAL = 86400
# Loopback, not the empty string. /metrics carries peer addresses, byte and
# packet counters, session states, MTU and RTT, and there is no auth on the
# endpoint, so binding "" (every interface) hands all of it to anyone who can
# route to :9258. A scrape normally happens on the node itself; an operator
# who wants a remote Prometheus opts in with --address.
DEFAULT_ADDRESS = "127.0.0.1"

PROC_SESSIONS = "/proc/pool/sessions"
PROC_TELEMETRY = "/proc/pool/telemetry"

# The kernel's /proc/pool/sessions column order, shared with
# linux/pool_sysinfo.c's pool_proc_sessions_show(). The kernel prints
#     IDX PEER PORT STATE SENT RECV PKTS_SENT REKEYS VIA SVC OWNER
# i.e. eleven fixed-width columns, where SENT/RECV are BYTES, REKEYS counts
# rekeys completed (RTT lives in /proc/pool/telemetry), VIA is the transport
# (tcp or ip253), SVC the service port the session was made for, and OWNER
# who holds it (accept, uid=N, admin, node, socket, -), never with a space.
#
# This table is the single place the exporter learns the layout, so a kernel
# column change is a one-line edit here rather than a silent mislabel, and the
# arity check in parse_sessions() names the mismatch instead of dropping rows.
SESSION_COLUMNS = (
    "idx",         # 0  %-4d  session index
    "peer_addr",   # 1  %pI6c peer address
    "port",        # 2  %-6d  peer port
    "state",       # 3  %-12s state name
    "bytes_sent",  # 4  %-12llu
    "bytes_recv",  # 5  %-12llu
    "packets_sent",  # 6 %-12llu
    "rekeys",      # 7  %-8u  rekeys completed
    "transport",   # 8  %-6s  tcp | ip253
    "service_port",  # 9 %-6u  the service the session was made for
    "owner",       # 10 %-10s who holds the session
)
EXPECTED_SESSION_COLS = len(SESSION_COLUMNS)

# The kernel's /proc/pool/telemetry layout, shared with
# linux/pool_sysinfo.c's pool_proc_telemetry_show(). The kernel prints ONE
# POSITIONAL header row --
#     IDX RTT(us) JITTER(us) LOSS(ppm) THRU(Mbps) MTU UPTIME(s) VIA RETX BAD-AUTH
# -- followed by one row per ESTABLISHED session with ten whitespace-
# separated fields. On TCP the RTT, jitter, loss and MTU are TCP's own
# figures; RETX and BAD-AUTH count IP 253's resends and the datagrams it
# dropped for failing authentication, and stay 0 on TCP. There are no "key: value" lines in this file; the old
# colon-based parser never matched and silently exported nothing. Like
# SESSION_COLUMNS, this table is the single place the exporter learns the
# layout, and the arity check in parse_telemetry() names the mismatch instead
# of exporting mislabelled columns.
TELEMETRY_COLUMNS = (
    "idx",         # 0  %-4d   session index
    "rtt_us",      # 1  %-12llu rtt_ns / 1000
    "jitter_us",   # 2  %-12llu jitter_ns / 1000
    "loss_ppm",    # 3  %-12u   loss rate in parts-per-million
    "thru_mbps",   # 4  %-12u   throughput_bps / 1000000
    "mtu",         # 5  %-6u    mtu_current
    "uptime_s",    # 6  %-12llu uptime_ns / 1000000000
    "transport",   # 7  %-6s    tcp | ip253
    "retransmits", # 8  %-10llu IP 253 packets sent again
    "bad_auth",    # 9  %-10llu IP 253 datagrams that did not authenticate
)
EXPECTED_TELEMETRY_COLS = len(TELEMETRY_COLUMNS)

# Metric storage
metrics = {}
metrics_lock = threading.Lock()


def parse_sessions(source=None):
    """Parse /proc/pool/sessions for session-level metrics.

    `source` may be any iterable of lines (or None to read the proc file);
    --self-test uses it to pin the parser to the kernel's format without
    needing a Linux host.
    """
    result = []
    if source is None:
        if not os.path.exists(PROC_SESSIONS):
            return result
        try:
            with open(PROC_SESSIONS, "r") as f:
                source = f.readlines()
        except IOError:
            return result
    # First line is the kernel's header ("IDX PEER ..."); skip it.
    for lineno, line in enumerate(source[1:], start=2):
        fields = line.split()
        if not fields:
            continue
        if len(fields) != EXPECTED_SESSION_COLS:
            # Naming the mismatch beats silently skipping the row: a kernel
            # that gained or dropped a column would otherwise export a
            # metric labelled with the wrong column and nothing would say.
            print(
                f"pool_exporter: {PROC_SESSIONS} line {lineno} has "
                f"{len(fields)} field(s), expected "
                f"{EXPECTED_SESSION_COLS} "
                f"({', '.join(SESSION_COLUMNS)}); skipping. "
                f"Update SESSION_COLUMNS and linux/pool_sysinfo.c together.",
                file=sys.stderr,
            )
            continue
        row = dict(zip(SESSION_COLUMNS, fields))
        # Validate idx and port as non-negative integers here. idx is the
        # key format_prometheus() looks telemetry up by and port is a peer
        # port; both used to pass through as bare strings, so a negative or
        # non-numeric value only blew up at render time and killed the
        # whole scrape. Skip the row instead of carrying it.
        try:
            idx_val = int(row["idx"])
            port_val = int(row["port"])
            svc_val = int(row["service_port"])
        except ValueError:
            print(
                f"pool_exporter: {PROC_SESSIONS} line {lineno}: "
                f"non-numeric idx/port/svc; skipping.",
                file=sys.stderr,
            )
            continue
        if idx_val < 0 or port_val < 0 or svc_val < 0:
            print(
                f"pool_exporter: {PROC_SESSIONS} line {lineno}: "
                f"negative idx/port/svc; skipping.",
                file=sys.stderr,
            )
            continue
        # /proc/pool/sessions exposes BYTES in SENT/RECV and packet counts
        # only for the sent direction. The kernel exposes no received-packet
        # count anywhere, so there is deliberately no packets_recv here --
        # carrying bytes_recv under that name would be a byte counter
        # wearing a packet name. See format_prometheus() for the matching
        # note where the old series used to be.
        try:
            result.append({
                "idx": row["idx"],
                "state": row["state"],
                "peer_addr": row["peer_addr"],
                "port": row["port"],
                "packets_sent": int(row["packets_sent"]),
                "bytes_sent": int(row["bytes_sent"]),
                "bytes_recv": int(row["bytes_recv"]),
                "rekeys": int(row["rekeys"]),
                "transport": row["transport"],
                "service_port": svc_val,
                "owner": row["owner"],
            })
        except (ValueError, IndexError):
            print(
                f"pool_exporter: {PROC_SESSIONS} line {lineno}: "
                f"non-numeric field; skipping.",
                file=sys.stderr,
            )
    return result


def parse_telemetry(source=None):
    """Parse /proc/pool/telemetry for per-session telemetry rows.

    Positional format: a header row beginning "IDX", then one row per
    ESTABLISHED session with ten whitespace-separated fields (see
    TELEMETRY_COLUMNS). `source` may be any iterable of lines (or None to
    read the proc file), for the same testability reason as
    parse_sessions().
    """
    result = []
    if source is None:
        if not os.path.exists(PROC_TELEMETRY):
            return result
        try:
            with open(PROC_TELEMETRY, "r") as f:
                source = f.readlines()
        except IOError:
            return result
    for lineno, line in enumerate(source, start=1):
        fields = line.split()
        if not fields:
            continue
        # Skip the positional header row ("IDX RTT(us) ..."): it has the
        # right arity but its values are unit strings, not numbers.
        if fields[0] == "IDX":
            continue
        if len(fields) != EXPECTED_TELEMETRY_COLS:
            # Naming the mismatch beats silently skipping the row: a kernel
            # that gained or dropped a column would otherwise export a
            # metric labelled with the wrong column and nothing would say.
            print(
                f"pool_exporter: {PROC_TELEMETRY} line {lineno} has "
                f"{len(fields)} field(s), expected "
                f"{EXPECTED_TELEMETRY_COLS} "
                f"({', '.join(TELEMETRY_COLUMNS)}); skipping. "
                f"Update TELEMETRY_COLUMNS and linux/pool_sysinfo.c together.",
                file=sys.stderr,
            )
            continue
        row = dict(zip(TELEMETRY_COLUMNS, fields))
        try:
            result.append({
                "idx": int(row["idx"]),
                "rtt_us": int(row["rtt_us"]),
                "jitter_us": int(row["jitter_us"]),
                "loss_ppm": int(row["loss_ppm"]),
                "thru_mbps": int(row["thru_mbps"]),
                "mtu": int(row["mtu"]),
                "uptime_s": int(row["uptime_s"]),
                "transport": row["transport"],
                "retransmits": int(row["retransmits"]),
                "bad_auth": int(row["bad_auth"]),
            })
        except ValueError:
            print(
                f"pool_exporter: {PROC_TELEMETRY} line {lineno}: "
                f"non-numeric field; skipping.",
                file=sys.stderr,
            )
    return result


def collect_metrics():
    """Collect all POOL metrics."""
    sessions = parse_sessions()
    telemetry = parse_telemetry()
    # Sessions appear in /proc/pool/sessions without a telemetry row (the
    # kernel emits telemetry only for ESTABLISHED sessions), so index
    # telemetry by session idx rather than assuming positional alignment.
    tel_by_idx = {row["idx"]: row for row in telemetry}
    with metrics_lock:
        metrics["sessions"] = sessions
        metrics["telemetry"] = telemetry
        metrics["telemetry_by_idx"] = tel_by_idx
        metrics["telemetry_sessions"] = len(telemetry)
        metrics["active_sessions"] = len(
            [s for s in sessions if s["state"] == "ESTABLISHED"]
        )
        metrics["total_packets_sent"] = sum(
            s["packets_sent"] for s in sessions
        )
        # No total_packets_recv: the kernel exposes no received-packet
        # count (only bytes_recv), and summing bytes under a packet name
        # would mislabel the metric.
        metrics["total_bytes_sent"] = sum(s["bytes_sent"] for s in sessions)
        metrics["total_bytes_recv"] = sum(s["bytes_recv"] for s in sessions)


def _label(v):
    """Escape a Prometheus label value.

    Label values are delimited by double quotes, so a `"` inside a value
    would end the value early and let the rest of the string be parsed as
    new labels -- label injection into the scrape. A backslash would escape
    the closing quote, and a literal newline would break the exposition
    line. The parser deliberately keeps peer_addr/state/idx verbatim from
    /proc (the kernel's own format could change, or a vendored kernel could
    differ), so the escaping has to happen here at render time.

    Escaping: `\\` -> `\\\\`, `"` -> `\\"`, newline -> `\\n`. A tab is left
    alone (it cannot terminate a quoted value; smoke.py pins the rendered
    bytes for the repo's hostile input, which carries a literal backslash-t
    and expects the backslash doubled).
    """
    s = str(v)
    s = s.replace("\\", "\\\\")
    s = s.replace('"', '\\"')
    s = s.replace("\n", "\\n")
    return s


def _family(lines, name, kind, help_text, samples):
    """One metric family: its HELP and TYPE once, then every sample.

    The text format allows one HELP and one TYPE line per metric name, before
    its first sample. They used to be repeated for every session, which a
    strict scraper rejects as soon as two sessions exist -- the whole page,
    not one series. A family with no samples is left out entirely.
    """
    if not samples:
        return
    lines.append(f"# HELP {name} {help_text}")
    lines.append(f"# TYPE {name} {kind}")
    for labels, value in samples:
        lines.append(f"{name}{{{labels}}} {value}" if labels
                     else f"{name} {value}")
    lines.append("")


def format_prometheus():
    """Format metrics as Prometheus text exposition."""
    lines = []
    with metrics_lock:
        _family(lines, "pool_active_sessions", "gauge",
                "Number of active POOL sessions",
                [("", metrics.get("active_sessions", 0))])
        _family(lines, "pool_packets_sent_total", "counter",
                "Total packets sent",
                [("", metrics.get("total_packets_sent", 0))])
        # Deliberately no pool_packets_recv_total (it used to carry the
        # sessions table's RECV value -- BYTES -- under a packet name):
        # the kernel counts received packets nowhere, so any "packets
        # received" series would mislabel bytes as packets. The byte
        # totals below are the honest export.
        _family(lines, "pool_bytes_sent_total", "counter",
                "Total bytes sent",
                [("", metrics.get("total_bytes_sent", 0))])
        _family(lines, "pool_bytes_recv_total", "counter",
                "Total bytes received",
                [("", metrics.get("total_bytes_recv", 0))])

        # Per-session metrics
        tel_by_idx = metrics.get("telemetry_by_idx", {})
        sessions = metrics.get("sessions", [])

        def sess_labels(sess):
            return (f'idx="{_label(sess["idx"])}",'
                    f'peer="{_label(sess["peer_addr"])}",'
                    f'state="{_label(sess["state"])}",'
                    f'via="{_label(sess["transport"])}",'
                    f'svc="{_label(sess["service_port"])}"')

        # RTT comes from /proc/pool/telemetry (per ESTABLISHED session,
        # keyed by idx). Sessions with no telemetry row -- not ESTABLISHED,
        # or telemetry unavailable -- emit nothing rather than a misleading
        # 0; the old constant-0 line existed only because the telemetry
        # parser was broken.
        rtt = []
        for sess in sessions:
            try:
                tel = tel_by_idx.get(int(sess["idx"]))
            except (ValueError, TypeError):
                tel = None
            if tel is not None:
                rtt.append((sess_labels(sess), tel["rtt_us"]))
        _family(lines, "pool_session_rtt_microseconds", "gauge",
                "Session RTT", rtt)
        _family(lines, "pool_session_rekeys", "counter",
                "Rekeys the session has completed",
                [(sess_labels(s), s["rekeys"]) for s in sessions])
        _family(lines, "pool_session_packets_sent", "counter",
                "Session packets sent",
                [(sess_labels(s), s["packets_sent"]) for s in sessions])
        # Deliberately no pool_session_packets_recv: the kernel counts
        # received packets nowhere (the sessions table gives bytes only).

        # Telemetry metrics: one series per session row from
        # /proc/pool/telemetry, carrying the positional columns the kernel
        # prints.
        _family(lines, "pool_telemetry_sessions", "gauge",
                "Sessions reporting telemetry",
                [("", metrics.get("telemetry_sessions", 0))])
        rows = metrics.get("telemetry", [])
        for series, key, kind, help_text in (
            ("pool_session_rtt_us", "rtt_us", "gauge",
             "Session RTT in microseconds (TCP's own estimate on TCP)"),
            ("pool_session_jitter_us", "jitter_us", "gauge",
             "Session jitter in microseconds"),
            ("pool_session_loss_ppm", "loss_ppm", "gauge",
             "Session loss in parts-per-million (TCP's retransmit share on TCP)"),
            ("pool_session_throughput_mbps", "thru_mbps", "gauge",
             "Session throughput in Mbps"),
            ("pool_session_mtu", "mtu", "gauge",
             "Session current MTU"),
            ("pool_session_uptime_s", "uptime_s", "gauge",
             "Session uptime in seconds"),
            ("pool_session_retransmits_total", "retransmits", "counter",
             "IP 253 packets this end sent again (0 on TCP)"),
            ("pool_session_bad_auth_total", "bad_auth", "counter",
             "IP 253 datagrams dropped for failing authentication (0 on TCP)"),
        ):
            _family(lines, series, kind, help_text,
                    [(f'idx="{_label(r["idx"])}",'
                      f'via="{_label(r["transport"])}"', r[key])
                     for r in rows])

    return "\n".join(lines) + "\n"


class MetricsHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler for Prometheus /metrics endpoint."""

    def do_GET(self):
        if self.path == "/metrics":
            body = format_prometheus().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"OK\n")
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, fmt, *args):
        pass  # suppress request logs


def collector_loop(interval):
    """Background thread that periodically collects metrics."""
    while True:
        collect_metrics()
        time.sleep(interval)


# --------------------------------------------------------------------------
# Self-test
# --------------------------------------------------------------------------
# Sample text matching the EXACT formats the kernel prints
# (linux/pool_sysinfo.c pool_proc_sessions_show / pool_proc_telemetry_show).
# If the kernel's proc layout changes, this test fails first -- which is the
# point: the exporter's column tables and the kernel must change together.

SELF_TEST_SESSIONS_TEXT = """\
IDX  PEER            PORT   STATE         SENT         RECV         PKTS_SENT    REKEYS   VIA    SVC    OWNER
1    2001:db8::1     4433   ESTABLISHED   12345678     87654321     15000        3        ip253  9253   uid=1000
2    2001:db8::2     4433   INIT_SENT     0            0            0            0        tcp    9253   accept
3    2001:db8::3     4433   REKEYING      42           0            1            0        tcp    9400   node
"""

SELF_TEST_TELEMETRY_TEXT = """\
IDX  RTT(us)      JITTER(us)   LOSS(ppm)    THRU(Mbps)   MTU    UPTIME(s)    VIA    RETX       BAD-AUTH
1    1234         56           250          78           1400   3600         ip253  7          2
3    9999         100          0            0            1400   10           tcp    0          0
"""

SELF_TEST_SESSIONS_BAD_ARITY = """\
IDX  PEER  PORT  STATE  SENT  RECV  PKTS_SENT  REKEYS  VIA  SVC  OWNER
1    2001:db8::1  4433  ESTABLISHED  1  2  3  tcp  9253
"""

SELF_TEST_TELEMETRY_BAD_ARITY = """\
IDX  RTT(us)  JITTER(us)  LOSS(ppm)  THRU(Mbps)  MTU  UPTIME(s)  VIA  RETX  BAD-AUTH
1    10       20          30         40          50   60   tcp  0  0  70
"""


def _self_test():
    """Pin the parsers and the rendered output to the kernel's proc formats.

    Runs on any platform (no /proc needed) so CI on Windows or macOS still
    catches exporter/kernel format drift.
    """
    # --- sessions parser ---------------------------------------------------
    sessions = parse_sessions(SELF_TEST_SESSIONS_TEXT.splitlines())
    assert len(sessions) == 3, f"expected 3 session rows, got {len(sessions)}"
    s0 = sessions[0]
    assert s0["idx"] == "1", s0
    assert s0["peer_addr"] == "2001:db8::1", s0
    assert s0["state"] == "ESTABLISHED", s0
    assert s0["port"] == "4433", s0
    assert s0["bytes_sent"] == 12345678, s0
    assert s0["bytes_recv"] == 87654321, s0
    assert s0["packets_sent"] == 15000, s0
    assert s0["rekeys"] == 3, s0
    assert s0["transport"] == "ip253", s0
    assert s0["service_port"] == 9253, s0
    assert s0["owner"] == "uid=1000", s0
    assert sessions[2]["owner"] == "node", sessions[2]
    assert "packets_recv" not in s0, \
        "kernel exposes no received-packet count; do not reintroduce it"

    # A bad-arity row must be skipped (with a warning), not mislabelled.
    bad = parse_sessions(SELF_TEST_SESSIONS_BAD_ARITY.splitlines())
    assert bad == [], f"bad-arity session row should be skipped, got {bad}"

    # Negative / non-numeric idx or port must be skipped (with a warning),
    # not carried through as strings for format_prometheus() to choke on.
    neg = parse_sessions([
        "IDX  PEER  PORT  STATE  SENT  RECV  PKTS_SENT  REKEYS  VIA  SVC  OWNER",
        "-1   2001:db8::1  4433  ESTABLISHED  1  2  3  0  tcp  9253  -",
        "4    2001:db8::1  -4433 ESTABLISHED  1  2  3  0  tcp  9253  -",
        "5    2001:db8::1  abc   ESTABLISHED  1  2  3  0  tcp  9253  -",
        "7    2001:db8::1  4433  ESTABLISHED  1  2  3  0  tcp  x     -",
        "6    2001:db8::1  4433  ESTABLISHED  1  2  3  0  tcp  9253  -",
    ])
    assert len(neg) == 1 and neg[0]["idx"] == "6", f"bad idx/port rows not skipped: {neg}"

    # --- telemetry parser ---------------------------------------------------
    tel = parse_telemetry(SELF_TEST_TELEMETRY_TEXT.splitlines())
    assert len(tel) == 2, f"expected 2 telemetry rows, got {len(tel)}"
    assert tel[0] == {
        "idx": 1, "rtt_us": 1234, "jitter_us": 56, "loss_ppm": 250,
        "thru_mbps": 78, "mtu": 1400, "uptime_s": 3600,
        "transport": "ip253", "retransmits": 7, "bad_auth": 2,
    }, tel[0]
    assert tel[1]["idx"] == 3 and tel[1]["rtt_us"] == 9999, tel[1]

    # The positional header row must be skipped, not parsed as a session.
    header_only = parse_telemetry(SELF_TEST_TELEMETRY_TEXT.splitlines()[:1])
    assert header_only == [], f"header row should be skipped, got {header_only}"

    # A bad-arity row must be skipped, not mislabelled.
    bad = parse_telemetry(SELF_TEST_TELEMETRY_BAD_ARITY.splitlines())
    assert bad == [], f"bad-arity telemetry row should be skipped, got {bad}"

    # Empty input is valid (e.g. no sessions, or no ESTABLISHED ones).
    assert parse_telemetry([]) == []
    assert parse_sessions([]) == []

    # --- end-to-end rendering ----------------------------------------------
    # Drive format_prometheus() with the exact dict collect_metrics()
    # builds, then check the rendered exposition.
    tel_by_idx = {row["idx"]: row for row in tel}
    saved = dict(metrics)
    try:
        with metrics_lock:
            metrics.clear()
            metrics.update({
                "sessions": sessions,
                "telemetry": tel,
                "telemetry_by_idx": tel_by_idx,
                "telemetry_sessions": len(tel),
                "active_sessions": len(
                    [s for s in sessions if s["state"] == "ESTABLISHED"]
                ),
                "total_packets_sent": sum(
                    s["packets_sent"] for s in sessions
                ),
                "total_bytes_sent": sum(s["bytes_sent"] for s in sessions),
                "total_bytes_recv": sum(s["bytes_recv"] for s in sessions),
            })
        out = format_prometheus()
    finally:
        with metrics_lock:
            metrics.clear()
            metrics.update(saved)

    # Real RTT value for the session that has a telemetry row.
    assert 'pool_session_rtt_microseconds{idx="1",peer="2001:db8::1",' \
        'state="ESTABLISHED",via="ip253",svc="9253"} 1234' in out, \
        "RTT series missing or wrong value"
    # RTT for exactly the sessions with a telemetry row (1 and 3; the kernel
    # prints rows only for ESTABLISHED and REKEYING), none for idx 2.
    rtt_lines = [ln for ln in out.splitlines()
                 if ln.startswith("pool_session_rtt_microseconds{")]
    rtt_idx = sorted(ln.split('idx="')[1].split('"')[0] for ln in rtt_lines)
    assert rtt_idx == ["1", "3"], f"RTT series for the wrong sessions: {rtt_lines}"
    # Per-session telemetry series present with idx and transport labels.
    assert 'pool_session_rtt_us{idx="1",via="ip253"} 1234' in out
    assert 'pool_session_jitter_us{idx="1",via="ip253"} 56' in out
    assert 'pool_session_loss_ppm{idx="1",via="ip253"} 250' in out
    assert 'pool_session_throughput_mbps{idx="1",via="ip253"} 78' in out
    assert 'pool_session_mtu{idx="1",via="ip253"} 1400' in out
    assert 'pool_session_uptime_s{idx="1",via="ip253"} 3600' in out
    assert 'pool_session_retransmits_total{idx="1",via="ip253"} 7' in out
    assert 'pool_session_bad_auth_total{idx="3",via="tcp"} 0' in out
    # One HELP and one TYPE per metric name: repeating them per session
    # makes a strict scraper reject the whole page.
    type_names = [ln.split()[2] for ln in out.splitlines()
                  if ln.startswith("# TYPE ")]
    assert len(type_names) == len(set(type_names)), \
        f"a TYPE line repeats: {sorted(type_names)}"
    help_names = [ln.split()[2] for ln in out.splitlines()
                  if ln.startswith("# HELP ")]
    assert len(help_names) == len(set(help_names)), "a HELP line repeats"
    rekey_lines = [ln for ln in out.splitlines()
                   if ln.startswith("pool_session_rekeys{")]
    assert len(rekey_lines) == 3, rekey_lines
    assert 'pool_telemetry_sessions 2' in out
    # The mislabelled received-packets series must be gone for good.
    assert "packets_recv" not in out, \
        "packets_recv series reintroduced; kernel has no such counter"
    # Bytes counters must survive.
    assert "pool_bytes_recv_total 87654321" in out
    assert "pool_bytes_sent_total 12345720" in out

    # --- argument validation -------------------------------------------------
    # Bad --port / --interval / --address values must be rejected up front
    # (exit 2 via parser.error), not deferred to a bind() OverflowError, a
    # collector thread that dies on the first sleep(), or a raw socket
    # traceback after the collector has started.
    for bad_argv, label in (
        (["--port", "0"], "port 0 (ephemeral-port ambush)"),
        (["--port", "65536"], "port above 65535"),
        (["--port", "-1"], "negative port"),
        (["--interval", "0"], "zero interval (busy loop)"),
        (["--interval", "-1"], "negative interval (dead collector)"),
        (["--interval", "-999999"], "deeply negative interval"),
        (["--interval", "86401"], "interval above the cap (never collects)"),
        (["--address", ""], "empty address (binds every interface)"),
        (["--address", "   "], "whitespace address (same)"),
        (["--address", "0.0.0.0"], "non-loopback address without --allow-remote"),
        (["--address", "::"], "wildcard IPv6 without --allow-remote"),
        (["--address", "192.168.1.10"], "non-loopback address without --allow-remote"),
    ):
        bad_parser = argparse.ArgumentParser(exit_on_error=False)
        bad_parser.add_argument("--port", type=int, default=DEFAULT_PORT)
        bad_parser.add_argument("--interval", type=int,
                                default=DEFAULT_INTERVAL)
        bad_parser.add_argument("--address", default=DEFAULT_ADDRESS)
        bad_args = bad_parser.parse_args(bad_argv)
        try:
            validate_args(bad_parser, bad_args)
        except SystemExit as e:
            assert e.code == 2, f"{label}: expected exit 2, got {e.code}"
        else:
            raise AssertionError(f"{label}: validate_args accepted it")

    # Boundary values that must pass.
    ok_parser = argparse.ArgumentParser()
    ok_parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    ok_parser.add_argument("--interval", type=int, default=DEFAULT_INTERVAL)
    ok_parser.add_argument("--address", default=DEFAULT_ADDRESS)
    ok_parser.add_argument("--allow-remote", action="store_true")
    validate_args(ok_parser, ok_parser.parse_args(
        ["--port", "1", "--interval", "1"]))
    validate_args(ok_parser, ok_parser.parse_args(
        ["--port", "65535", "--interval", str(MAX_INTERVAL)]))
    # Loopback and --allow-remote non-loopback values must pass.
    validate_args(ok_parser, ok_parser.parse_args(["--address", "::1"]))
    validate_args(ok_parser, ok_parser.parse_args(["--address", "localhost"]))
    validate_args(ok_parser, ok_parser.parse_args(
        ["--address", "0.0.0.0", "--allow-remote"]))

    # --- label escaping -------------------------------------------------------
    # A hostile kernel row (peer_addr carrying a quote or a backslash) must
    # not be able to inject labels into the scrape: _label() escapes \, "
    # and newline before interpolation.
    assert _label('a"b') == 'a\\"b'
    assert _label('a\\b') == 'a\\\\b'
    assert _label('a\nb') == 'a\\nb'
    assert _label('2001:db8::1') == '2001:db8::1'  # tame values pass through

    print("SELF-TEST PASS")
    return 0


def validate_args(parser, args):
    """Range-check the arguments argparse cannot constrain.

    argparse's type=int accepts any integer; the invalid ones are only
    caught deep inside socket.bind() (as an OverflowError traceback for
    out-of-range ports) or inside the collector thread (a ValueError that
    kills collection for a negative interval, or a busy-loop for 0). Reject
    them here, before anything starts, so a bad flag exits with the parser's
    clean usage error instead of a traceback or a silently dead collector.

    --address is validated too: an empty string would re-bind every
    interface (the unauthenticated exposure DEFAULT_ADDRESS was written to
    prevent), and an unparseable one would die as a raw socket.gaierror
    traceback after the collector thread has already started.
    """
    if not PORT_MIN <= args.port <= PORT_MAX:
        parser.error(
            f"--port must be between {PORT_MIN} and {PORT_MAX} "
            f"(got {args.port})"
        )
    if args.interval < MIN_INTERVAL:
        parser.error(
            f"--interval must be at least {MIN_INTERVAL} second "
            f"(got {args.interval}); 0 would busy-loop the collector and "
            f"negative values kill it"
        )
    if args.interval > MAX_INTERVAL:
        parser.error(
            f"--interval must be at most {MAX_INTERVAL} seconds "
            f"(got {args.interval}); a longer interval is an effective "
            f"\"never collect again\""
        )
    if not args.address or not args.address.strip():
        parser.error(
            "--address must not be empty; an empty address re-binds every "
            "interface, which serves unauthenticated metrics to the whole "
            "network"
        )
    # Non-loopback addresses are refused without an explicit --allow-remote:
    # the endpoint has no auth, and a mistyped --address would otherwise
    # quietly serve peer addresses, counters and session states to anyone
    # who can route to the host. Loopback literals are fine on their own.
    if args.address.strip() not in ("127.0.0.1", "::1", "localhost") \
            and not getattr(args, "allow_remote", False):
        parser.error(
            f"--address {args.address!r} is not loopback; refusing to bind "
            "an unauthenticated metrics endpoint to a remote interface. "
            "Pass --allow-remote if remote scrapes are intended"
        )
    if args.address.strip() not in ("127.0.0.1", "::1", "localhost") \
            and getattr(args, "allow_remote", False):
        print(
            f"WARNING: --allow-remote set; binding unauthenticated metrics "
            f"to {args.address}:{args.port}. Anyone who can reach this "
            "endpoint can read peer addresses, counters and session states.",
            file=sys.stderr,
        )


def main():
    parser = argparse.ArgumentParser(
        description="Prometheus exporter for POOL protocol metrics"
    )
    parser.add_argument(
        "--port", type=int, default=DEFAULT_PORT, help="HTTP port (default: 9258)"
    )
    parser.add_argument(
        "--address",
        default=DEFAULT_ADDRESS,
        help="Address to bind (default: 127.0.0.1, i.e. this node only; "
             "pass an explicit address such as :: or 0.0.0.0 to serve "
             "metrics to other hosts -- the endpoint has no auth)",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=DEFAULT_INTERVAL,
        help="Collection interval in seconds (default: 5)",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run the format self-test (no /proc needed) and exit",
    )
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="Allow binding --address to a non-loopback interface. The "
             "/metrics endpoint has no authentication, so only enable this "
             "on networks where remote scrapes are intended",
    )
    args = parser.parse_args()

    if args.self_test:
        sys.exit(_self_test())

    validate_args(parser, args)

    print(f"POOL Prometheus exporter starting on {args.address}:{args.port}")

    # Initial collection
    collect_metrics()

    # Background collector
    t = threading.Thread(target=collector_loop, args=(args.interval,), daemon=True)
    t.start()

    # A bad address or a busy port would otherwise die as a raw traceback
    # after the collector thread has already started (same class as the
    # pre-round-4 --port bug): surface it as a clean usage error instead.
    try:
        server = http.server.ThreadingHTTPServer((args.address, args.port), MetricsHandler)
    except OSError as e:
        parser.error(f"cannot bind {args.address}:{args.port}: {e}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.shutdown()


if __name__ == "__main__":
    main()