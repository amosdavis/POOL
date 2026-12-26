package steps

import (
	"regexp"
	"strings"
	"testing"
)

/* The S10 coupling.
 *
 * /proc/pool/sessions and /proc/pool/telemetry are printed by
 * linux/pool_sysinfo.c and consumed by tools/pool_exporter.py. Nothing
 * connects the two at compile time, so a column added or reordered in the
 * kernel is a silent mislabel in the exporter: the arity check in its parsers
 * catches a *count* change but a reorder passes straight through. These tests
 * read the kernel's header rows (the quoted column names) and data-row
 * conversions and the exporter's SESSION_COLUMNS / TELEMETRY_COLUMNS, and
 * assert they describe the same tables.
 *
 * They live in a _test.go file so that go test runs them; CI runs the whole
 * test binary (pool-bdd.test) with no -run filter, so they run beside the
 * scenarios. (They used to sit in procinfo_steps.go, where go test never
 * looked, and so caught nothing.)
 */

// kernelToExporter names, for each kernel header column, the exporter field
// it must map to. A kernel column missing here fails the test: add it here
// and to the exporter's table together.
var sessionsKernelToExporter = map[string]string{
	"IDX": "idx", "PEER": "peer_addr", "PORT": "port", "STATE": "state",
	"SENT": "bytes_sent", "RECV": "bytes_recv", "PKTS_SENT": "packets_sent",
	"REKEYS": "rekeys", "VIA": "transport", "SVC": "service_port",
	"OWNER": "owner",
}

var telemetryKernelToExporter = map[string]string{
	"IDX": "idx", "RTT(us)": "rtt_us", "JITTER(us)": "jitter_us",
	"LOSS(ppm)": "loss_ppm", "THRU(Mbps)": "thru_mbps", "MTU": "mtu",
	"UPTIME(s)": "uptime_s", "VIA": "transport", "RETX": "retransmits",
	"BAD-AUTH": "bad_auth",
}

func sysinfoSource(t *testing.T) string {
	t.Helper()
	src, err := repoReadFileNL(repoFile("linux/pool_sysinfo.c"))
	if err != nil {
		t.Fatalf("cannot read linux/pool_sysinfo.c: %v", err)
	}
	return string(src)
}

var seqPrintfRe = regexp.MustCompile(`seq_printf\(m,\s*"([^"]*)"\s*,([^;]*)\);`)
var quotedRe = regexp.MustCompile(`"([^"]*)"`)

// formatFields splits a C format string into its conversions; the trailing
// "\n" escape is text in the source, not whitespace, so it goes first.
func formatFields(f string) []string {
	return strings.Fields(strings.ReplaceAll(f, `\n`, " "))
}

func allStringConversions(fields []string) bool {
	for _, f := range fields {
		if !strings.HasPrefix(f, "%-") || !strings.HasSuffix(f, "s") {
			return false
		}
	}
	return true
}

// kernelTable returns the column names of the header row whose first two
// names are "IDX" and second, and the conversions of the first data row
// printed after it with the same number of columns.
func kernelTable(t *testing.T, second string) (names, conversions []string) {
	t.Helper()
	s := sysinfoSource(t)
	matches := seqPrintfRe.FindAllStringSubmatchIndex(s, -1)
	headerAt := -1
	for i, m := range matches {
		fmtFields := formatFields(s[m[2]:m[3]])
		if !allStringConversions(fmtFields) {
			continue
		}
		var got []string
		for _, q := range quotedRe.FindAllStringSubmatch(s[m[4]:m[5]], -1) {
			got = append(got, q[1])
		}
		if len(got) >= 2 && got[0] == "IDX" && got[1] == second {
			if len(got) != len(fmtFields) {
				t.Fatalf("header row IDX %s: %d names for %d conversions", second, len(got), len(fmtFields))
			}
			names = got
			headerAt = i
			break
		}
	}
	if headerAt < 0 {
		t.Fatalf("no header row starting \"IDX\", %q in linux/pool_sysinfo.c", second)
	}
	for _, m := range matches[headerAt+1:] {
		fmtFields := formatFields(s[m[2]:m[3]])
		if len(fmtFields) == len(names) && !allStringConversions(fmtFields) {
			return names, fmtFields
		}
	}
	t.Fatalf("no data row with %d columns after the IDX %s header in linux/pool_sysinfo.c", len(names), second)
	return nil, nil
}

// exporterColumns parses one of tools/pool_exporter.py's column tuples.
func exporterColumns(t *testing.T, table string) []string {
	t.Helper()
	src, err := repoReadFileNL(repoFile("tools/pool_exporter.py"))
	if err != nil {
		t.Fatalf("cannot read tools/pool_exporter.py: %v", err)
	}
	re := regexp.MustCompile(`(?s)\n` + table + `\s*=\s*\((.*?)\n\)`)
	m := re.FindStringSubmatch(string(src))
	if m == nil {
		t.Fatalf("no %s tuple found in tools/pool_exporter.py", table)
	}
	var out []string
	for _, line := range strings.Split(m[1], "\n") {
		code := line
		if i := strings.Index(code, "#"); i >= 0 {
			code = code[:i]
		}
		if q := quotedRe.FindStringSubmatch(code); q != nil {
			out = append(out, q[1])
		}
	}
	if len(out) == 0 {
		t.Fatalf("%s parsed to zero names", table)
	}
	return out
}

func conversionKind(c string) string {
	switch {
	case strings.HasSuffix(c, "I6c"):
		return "addr"
	case strings.HasSuffix(c, "d"), strings.HasSuffix(c, "u"):
		return "int"
	case strings.HasSuffix(c, "s"):
		return "str"
	}
	return ""
}

func checkTable(t *testing.T, second, table string, mapping map[string]string, kinds map[string]string) {
	names, convs := kernelTable(t, second)
	cols := exporterColumns(t, table)
	if len(cols) != len(names) {
		t.Fatalf("S10: the exporter's %s has %d columns but the kernel prints %d\nkernel: %v\nexporter: %v",
			table, len(cols), len(names), names, cols)
	}
	for i, n := range names {
		want, ok := mapping[n]
		if !ok {
			t.Errorf("S10: kernel column %d %q has no exporter name in this test's map; "+
				"add it here and to %s together", i, n, table)
			continue
		}
		if cols[i] != want {
			t.Errorf("S10: column %d is %q in linux/pool_sysinfo.c, so %s[%d] must be %q, not %q",
				i, n, table, i, want, cols[i])
		}
		kind := conversionKind(convs[i])
		if kind == "" {
			t.Errorf("S10: unrecognised conversion %q in column %d (%q)", convs[i], i, n)
			continue
		}
		if wantKind, ok := kinds[want]; ok && wantKind != kind {
			t.Errorf("S10: %s column %d (%q) is printed as %q (%s), expected %s",
				table, i, want, convs[i], kind, wantKind)
		}
	}
}

func TestProcSessionsColumns(t *testing.T) {
	checkTable(t, "PEER", "SESSION_COLUMNS", sessionsKernelToExporter, map[string]string{
		"idx": "int", "peer_addr": "addr", "port": "int", "state": "str",
		"bytes_sent": "int", "bytes_recv": "int", "packets_sent": "int",
		"rekeys": "int", "transport": "str", "service_port": "int",
		"owner": "str",
	})
	for _, c := range exporterColumns(t, "SESSION_COLUMNS") {
		if c == "rtt_us" {
			t.Errorf("S10: SESSION_COLUMNS contains rtt_us, which /proc/pool/sessions " +
				"does not print; RTT comes from /proc/pool/telemetry")
		}
	}
}

func TestProcTelemetryColumns(t *testing.T) {
	checkTable(t, "RTT(us)", "TELEMETRY_COLUMNS", telemetryKernelToExporter, map[string]string{
		"idx": "int", "rtt_us": "int", "jitter_us": "int", "loss_ppm": "int",
		"thru_mbps": "int", "mtu": "int", "uptime_s": "int",
		"transport": "str", "retransmits": "int", "bad_auth": "int",
	})
}

// TestProcOwnerColumnIsOneField: the exporter splits rows on whitespace, so
// a value with a space in it ("uid 1000") is two fields and the row fails the
// arity check -- it is skipped, and its session vanishes from the metrics.
func TestProcOwnerColumnIsOneField(t *testing.T) {
	s := sysinfoSource(t)
	f := regexp.MustCompile(`snprintf\(owner,\s*sizeof\(owner\),\s*"([^"]*)"`).FindStringSubmatch(s)
	if f == nil {
		t.Fatalf("no snprintf(owner, ...) in linux/pool_sysinfo.c")
	}
	if strings.ContainsAny(f[1], " \t") {
		t.Errorf("S10: the OWNER format %q prints a space, splitting the column", f[1])
	}
	blk := regexp.MustCompile(`(?s)strscpy\(owner,(.*?)sizeof\(owner\)\)`).FindStringSubmatch(s)
	if blk == nil {
		t.Fatalf("no strscpy(owner, ...) in linux/pool_sysinfo.c")
	}
	for _, q := range quotedRe.FindAllStringSubmatch(blk[1], -1) {
		if q[1] == "" || strings.ContainsAny(q[1], " \t") {
			t.Errorf("S10: OWNER value %q is not one non-empty field", q[1])
		}
	}
}

func TestExporterArityCheckNamesTheMismatch(t *testing.T) {
	// The exporter's own guards must compare against the real column counts,
	// not literals that can drift independently of the tables.
	src, err := repoReadFileNL(repoFile("tools/pool_exporter.py"))
	if err != nil {
		t.Fatalf("cannot read tools/pool_exporter.py: %v", err)
	}
	s := string(src)
	for _, pin := range []string{
		"EXPECTED_SESSION_COLS = len(SESSION_COLUMNS)",
		"EXPECTED_TELEMETRY_COLS = len(TELEMETRY_COLUMNS)",
		"len(fields) != EXPECTED_SESSION_COLS",
		"len(fields) != EXPECTED_TELEMETRY_COLS",
	} {
		if !strings.Contains(s, pin) {
			t.Errorf("S10: tools/pool_exporter.py lacks %q; the arity check is not tied to the table", pin)
		}
	}
}
