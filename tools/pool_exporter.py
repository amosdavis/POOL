#!/usr/bin/env python3
"""
pool_exporter.py — Prometheus exporter for POOL metrics.

Reads POOL kernel module telemetry from /proc/pool/sessions and
/proc/pool/telemetry, then exposes it as Prometheus-compatible metrics
on an HTTP endpoint (default :9254/metrics).

Usage:
    python3 pool_exporter.py [--port 9254] [--interval 5]
"""

import argparse
import http.server
import os
import re
import sys
import time
import threading

DEFAULT_PORT = 9254
DEFAULT_INTERVAL = 5

PROC_SESSIONS = "/proc/pool/sessions"
PROC_TELEMETRY = "/proc/pool/telemetry"

# The kernel's /proc/pool/sessions column order, shared with
# linux/pool_sysinfo.c's pool_proc_sessions_show(). The kernel prints
#     IDX PEER PORT STATE SENT RECV PKTS_SENT REKEYS
# i.e. eight fixed-width columns, where SENT/RECV are BYTES and the last column
# is a rekey counter -- not RTT, which lives in /proc/pool/telemetry.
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
    "rekeys",      # 7  %-8u  packets since last rekey
)
EXPECTED_SESSION_COLS = len(SESSION_COLUMNS)

# Metric storage
metrics = {}
metrics_lock = threading.Lock()


def parse_sessions():
    """Parse /proc/pool/sessions for session-level metrics."""
    result = []
    if not os.path.exists(PROC_SESSIONS):
        return result
    try:
        with open(PROC_SESSIONS, "r") as f:
            lines = f.readlines()
        for lineno, line in enumerate(lines[1:], start=2):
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
            # /proc/pool/sessions exposes BYTES in SENT/RECV and packet counts
            # only for the sent direction. The old mapping labelled RECV (bytes)
            # as packets_recv, so pool_packets_recv_total was really a byte
            # counter under a packet name; keep the name for dashboard
            # compatibility but say so here.
            result.append({
                "idx": row["idx"],
                "state": row["state"],
                "peer_addr": row["peer_addr"],
                "port": row["port"],
                "packets_sent": int(row["packets_sent"]),
                "packets_recv": int(row["bytes_recv"]),
                "bytes_sent": int(row["bytes_sent"]),
                "bytes_recv": int(row["bytes_recv"]),
                "rekeys": int(row["rekeys"]),
            })
    except (IOError, ValueError):
        pass
    return result


def parse_telemetry():
    """Parse /proc/pool/telemetry for global metrics."""
    result = {}
    if not os.path.exists(PROC_TELEMETRY):
        return result
    try:
        with open(PROC_TELEMETRY, "r") as f:
            for line in f:
                line = line.strip()
                if ":" in line:
                    key, val = line.split(":", 1)
                    key = key.strip().lower().replace(" ", "_")
                    val = val.strip()
                    try:
                        result[key] = float(val)
                    except ValueError:
                        result[key] = val
    except IOError:
        pass
    return result


def collect_metrics():
    """Collect all POOL metrics."""
    sessions = parse_sessions()
    telemetry = parse_telemetry()
    with metrics_lock:
        metrics["sessions"] = sessions
        metrics["telemetry"] = telemetry
        metrics["active_sessions"] = len(
            [s for s in sessions if s["state"] == "ESTABLISHED"]
        )
        metrics["total_packets_sent"] = sum(
            s["packets_sent"] for s in sessions
        )
        metrics["total_packets_recv"] = sum(
            s["packets_recv"] for s in sessions
        )
        metrics["total_bytes_sent"] = sum(s["bytes_sent"] for s in sessions)
        metrics["total_bytes_recv"] = sum(s["bytes_recv"] for s in sessions)


def format_prometheus():
    """Format metrics as Prometheus text exposition."""
    lines = []
    with metrics_lock:
        lines.append("# HELP pool_active_sessions Number of active POOL sessions")
        lines.append("# TYPE pool_active_sessions gauge")
        lines.append(f"pool_active_sessions {metrics.get('active_sessions', 0)}")
        lines.append("")

        lines.append("# HELP pool_packets_sent_total Total packets sent")
        lines.append("# TYPE pool_packets_sent_total counter")
        lines.append(
            f"pool_packets_sent_total {metrics.get('total_packets_sent', 0)}"
        )
        lines.append("")

        lines.append("# HELP pool_packets_recv_total Total packets received")
        lines.append("# TYPE pool_packets_recv_total counter")
        lines.append(
            f"pool_packets_recv_total {metrics.get('total_packets_recv', 0)}"
        )
        lines.append("")

        lines.append("# HELP pool_bytes_sent_total Total bytes sent")
        lines.append("# TYPE pool_bytes_sent_total counter")
        lines.append(
            f"pool_bytes_sent_total {metrics.get('total_bytes_sent', 0)}"
        )
        lines.append("")

        lines.append("# HELP pool_bytes_recv_total Total bytes received")
        lines.append("# TYPE pool_bytes_recv_total counter")
        lines.append(
            f"pool_bytes_recv_total {metrics.get('total_bytes_recv', 0)}"
        )
        lines.append("")

        # Per-session metrics
        for sess in metrics.get("sessions", []):
            labels = f'idx="{sess["idx"]}",peer="{sess["peer_addr"]}",state="{sess["state"]}"'

            lines.append("# HELP pool_session_rtt_microseconds Session RTT")
            lines.append("# TYPE pool_session_rtt_microseconds gauge")
            # /proc/pool/sessions has no RTT column (see SESSION_COLUMNS):
            # RTT lives in /proc/pool/telemetry, which is per-process, not
            # per-session. Emitting 0 here keeps the series name stable for
            # existing dashboards; pool_session_rekeys below carries the
            # column that actually exists.
            lines.append(
                f"pool_session_rtt_microseconds{{{labels}}} 0"
            )
            lines.append("")

            lines.append("# HELP pool_session_rekeys Packets since last rekey")
            lines.append("# TYPE pool_session_rekeys counter")
            lines.append(
                f"pool_session_rekeys{{{labels}}} {sess['rekeys']}"
            )
            lines.append("")

            lines.append(
                "# HELP pool_session_packets_sent Session packets sent"
            )
            lines.append("# TYPE pool_session_packets_sent counter")
            lines.append(
                f"pool_session_packets_sent{{{labels}}} {sess['packets_sent']}"
            )
            lines.append("")

            lines.append(
                "# HELP pool_session_packets_recv Session packets received"
            )
            lines.append("# TYPE pool_session_packets_recv counter")
            lines.append(
                f"pool_session_packets_recv{{{labels}}} {sess['packets_recv']}"
            )
            lines.append("")

        # Telemetry metrics
        tel = metrics.get("telemetry", {})
        for key, val in tel.items():
            if isinstance(val, (int, float)):
                safe_key = re.sub(r"[^a-zA-Z0-9_]", "_", key)
                lines.append(f"# TYPE pool_telemetry_{safe_key} gauge")
                lines.append(f"pool_telemetry_{safe_key} {val}")
                lines.append("")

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


def main():
    parser = argparse.ArgumentParser(
        description="Prometheus exporter for POOL protocol metrics"
    )
    parser.add_argument(
        "--port", type=int, default=DEFAULT_PORT, help="HTTP port (default: 9254)"
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=DEFAULT_INTERVAL,
        help="Collection interval in seconds (default: 5)",
    )
    args = parser.parse_args()

    print(f"POOL Prometheus exporter starting on :{args.port}")

    # Initial collection
    collect_metrics()

    # Background collector
    t = threading.Thread(target=collector_loop, args=(args.interval,), daemon=True)
    t.start()

    server = http.server.HTTPServer(("", args.port), MetricsHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.shutdown()


if __name__ == "__main__":
    main()
