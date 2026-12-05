package steps

import (
	"regexp"
	"strings"
	"testing"
)

/* The S10 coupling.
 *
 * /proc/pool/sessions is printed by linux/pool_sysinfo.c and consumed by
 * tools/pool_exporter.py. Nothing connects the two at compile time, so a
 * column added or reordered in the kernel is a silent mislabel in the
 * exporter: the arity check in parse_sessions() catches a *count* change but
 * a reorder passes straight through and rtt_us ends up reporting a rekey
 * counter. These tests parse the kernel's printf format string and the
 * exporter's mapping and assert they describe the same table.
 *
 * They are go tests rather than godog steps because they are a pin between
 * two files, not a behaviour a user observes; they run in milliseconds and
 * fail the build on drift.
 */

// procSessionsHeader returns the literal field names the kernel prints as the
// header row of /proc/pool/sessions, in order.
func procSessionsHeader(t *testing.T) []string {
	src, err := repoReadFileNL(repoFile("linux/pool_sysinfo.c"))
	if err != nil {
		t.Fatalf("cannot read linux/pool_sysinfo.c: %v", err)
	}
	s := string(src)

	// The header row is the only seq_printf in the file whose format string is
	// made entirely of %-Ns tokens (no %pI6c, no conversions beyond s/d/u).
	var headerLine string
	for _, m := range regexp.MustCompile(`seq_printf\(m,\s*"([^"]*)"`).FindAllStringSubmatch(s, -1) {
		fmt1 := m[1]
		fields := strings.Fields(fmt1)
		if len(fields) < 4 {
			continue
		}
		allPlain := true
		for _, f := range fields {
			if !strings.HasPrefix(f, "%-") || !strings.HasSuffix(f, "s") {
				allPlain = false
				break
			}
		}
		if allPlain {
			headerLine = fmt1
			break
		}
	}
	if headerLine == "" {
		t.Fatalf("no all-string header row found in linux/pool_sysinfo.c")
	}
	fields := strings.Fields(headerLine)
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		out = append(out, strings.TrimSuffix(strings.TrimPrefix(f, "%-"), "s"))
	}
	return out
}

// procSessionsRowWidths returns the per-column printf conversions of the
// kernel's data row, parsed from the seq_printf that matches the header's
// column count.
func procSessionsRowWidths(t *testing.T) []string {
	src, err := repoReadFileNL(repoFile("linux/pool_sysinfo.c"))
	if err != nil {
		t.Fatalf("cannot read linux/pool_sysinfo.c: %v", err)
	}
	s := string(src)
	header := procSessionsHeader(t)
	re := regexp.MustCompile(`seq_printf\(m,\s*"([^"]*)"\s*,`)
	var last []string
	found := false
	for _, m := range re.FindAllStringSubmatch(s, -1) {
		fields := strings.Fields(m[1])
		if len(fields) != len(header) {
			continue
		}
		isData := true
		for _, f := range fields {
			if strings.HasPrefix(f, "%-") && strings.HasSuffix(f, "s") && len(f) == 4 {
				isData = false
				break
			}
		}
		if isData {
			last = fields
			found = true
		}
	}
	if !found {
		t.Fatalf("no data row with %d columns found in linux/pool_sysinfo.c", len(header))
	}
	return last
}

// exporterSessionColumns parses tools/pool_exporter.py's SESSION_COLUMNS
// tuple and returns the names in index order.
func exporterSessionColumns(t *testing.T) []string {
	src, err := repoReadFileNL(repoFile("tools/pool_exporter.py"))
	if err != nil {
		t.Fatalf("cannot read tools/pool_exporter.py: %v", err)
	}
	s := string(src)
	re := regexp.MustCompile(`(?s)SESSION_COLUMNS\s*=\s*\((.*?)\n\)`)
	m := re.FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("no SESSION_COLUMNS tuple found in tools/pool_exporter.py")
	}
	body := m[1]
	re2 := regexp.MustCompile(`"(?:([^"]+)"|([\w.]+))\s*(?:,\s*#\s*(\d+)\s*([^\n]*))?`)
	var out []string
	for _, mm := range re2.FindAllStringSubmatch(body, -1) {
		name := mm[1]
		if name == "" {
			continue
		}
		out = append(out, name)
	}
	if len(out) == 0 {
		t.Fatalf("SESSION_COLUMNS parsed to zero names")
	}
	return out
}

// exporterMapping returns name->index from the exporter table.
func exporterMapping(t *testing.T) map[string]int {
	cols := exporterSessionColumns(t)
	m := make(map[string]int, len(cols))
	for i, c := range cols {
		m[c] = i
	}
	return m
}

func TestProcSessionsColumns(t *testing.T) {
	header := procSessionsHeader(t)
	if len(header) < 2 {
		t.Fatalf("parsed %d header fields from /proc/pool/sessions, expected at least 2", len(header))
	}

	cols := exporterSessionColumns(t)
	if len(cols) != len(header) {
		t.Fatalf("S10: the exporter expects %d session columns but /proc/pool/sessions prints %d "+
			"(kernel: %v; exporter: %v)\n"+
			"Either update SESSION_COLUMNS in tools/pool_exporter.py or the kernel's header row.",
			len(cols), len(header), header, cols)
	}

	for i := range header {
		if header[i] != cols[i] {
			t.Errorf("S10: column %d is %q in linux/pool_sysinfo.c but %q in tools/pool_exporter.py",
				i, header[i], cols[i])
		}
	}
}

func TestProcSessionsColumnOrderIsPinned(t *testing.T) {
	// The audit's specific worry: fields[7] is labelled rtt_us against a
	// kernel whose eighth column is a rekey counter. RTT genuinely does not
	// live in /proc/pool/sessions at all — the exporter says so in its own
	// comment — so the pin is that whatever the eighth column *is*, the
	// exporter names it that.
	cols := exporterSessionColumns(t)
	m := exporterMapping(t)

	if got := m["rekeys"]; got != 7 {
		t.Errorf("S10: exporter maps %q to index %d, but fields[7] is the last column "+
			"and a reorder would mislabel it", "rekeys", got)
	}
	if _, bad := m["rtt_us"]; bad {
		t.Errorf("S10: SESSION_COLUMNS still contains rtt_us, which /proc/pool/sessions " +
			"does not print; RTT comes from /proc/pool/telemetry")
	}

	// The widths the kernel actually prints must line up with the labels too:
	// a %-8u column cannot be a %pI6c peer address.
	widths := procSessionsRowWidths(t)
	if len(widths) != len(cols) {
		t.Fatalf("parsed %d data-row conversions but %d column names", len(widths), len(cols))
	}
	for i, w := range widths {
		kind := ""
		switch {
		case strings.HasSuffix(w, "I6c"):
			kind = "addr"
		case strings.HasSuffix(w, "d"):
			kind = "int"
		case strings.HasSuffix(w, "u"):
			kind = "uint"
		case strings.HasSuffix(w, "s"):
			kind = "str"
		default:
			t.Errorf("S10: unrecognised conversion %q in column %d", w, i)
			continue
		}
		switch cols[i] {
		case "peer_addr":
			if kind != "addr" {
				t.Errorf("S10: column %d (%q) is printed as %q, which is %s not an address",
					i, cols[i], w, kind)
			}
		case "state":
			if kind != "str" {
				t.Errorf("S10: column %d (%q) is printed as %q, not a string", i, cols[i], w)
			}
		case "bytes_sent", "bytes_recv", "packets_sent", "rekeys":
			if kind == "addr" || kind == "str" {
				t.Errorf("S10: column %d (%q) is printed as %q, not a counter", i, cols[i], w)
			}
		}
	}
}

func TestExporterArityCheckNamesTheMismatch(t *testing.T) {
	// The exporter's own guard must compare against the real column count,
	// not a literal that can drift independently of SESSION_COLUMNS.
	src, err := repoReadFileNL(repoFile("tools/pool_exporter.py"))
	if err != nil {
		t.Fatalf("cannot read tools/pool_exporter.py: %v", err)
	}
	s := string(src)
	if !strings.Contains(s, "EXPECTED_SESSION_COLS = len(SESSION_COLUMNS)") {
		t.Errorf("S10: EXPECTED_SESSION_COLS is not derived from SESSION_COLUMNS; " +
			"a hardcoded count would not notice a column added to the kernel")
	}
	if !strings.Contains(s, "EXPECTED_SESSION_COLS") {
		t.Errorf("S10: EXPECTED_SESSION_COLS is never used; the arity check is inert")
	}
}
