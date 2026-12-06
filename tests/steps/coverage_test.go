package steps

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

/*
TestStepCoverage reports, per feature file, how many of the feature's step
lines have a registered step definition and how many do not. It is the
mechanism behind the "0 undefined" target: godog's own summary counts pickle
steps (Background lines included), so it cannot say which feature a step
belongs to. This one can.

It is a *report*, not an assertion, so it never fails the build — the
assertion is Strict in godog_test.go, which turns any undefined step red.
Run with GODOG_COVERAGE=1 to see the per-feature table and the list of
unmatched step texts.
*/
func TestStepCoverage(t *testing.T) {
	if os.Getenv("GODOG_COVERAGE") == "" {
		t.Skip("set GODOG_COVERAGE=1 for the per-feature step coverage report")
	}

	pats := registeredStepPatterns(t)
	t.Logf("registered step patterns: %d", len(pats))
	compiled := make([]*regexp.Regexp, 0, len(pats))
	for _, p := range pats {
		r, err := regexp.Compile("^(?:" + p + ")$")
		if err != nil {
			t.Fatalf("bad pattern %q: %v", p, err)
		}
		compiled = append(compiled, r)
	}

	stepLine := regexp.MustCompile(`(?m)^\s*(?:Given|When|Then|And|But|\*)\s+(.+?)\s*$`)
	feats, err := filepath.Glob("../features/*.feature")
	if err != nil {
		t.Fatal(err)
	}

	type stat struct{ total, matched int }
	per := map[string]*stat{}
	missing := map[string]int{}
	totTotal, totMatched := 0, 0

	for _, f := range feats {
		name := f[strings.LastIndex(f, "/")+1:]
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		st := &stat{}
		for _, m := range stepLine.FindAllStringSubmatch(string(b), -1) {
			st.total++
			totTotal++
			u := m[1]
			for _, r := range compiled {
				if r.MatchString(u) {
					st.matched++
					totMatched++
					break
				}
			}
			if !isMatched(compiled, u) {
				missing[u]++
			}
		}
		per[name] = st
	}

	names := make([]string, 0, len(per))
	for n := range per {
		names = append(names, n)
	}
	sort.Strings(names)

	t.Logf("%-34s %7s %7s %7s", "feature", "steps", "matched", "UNMATCHED")
	for _, n := range names {
		s := per[n]
		flag := ""
		if s.matched < s.total {
			flag = "  <--"
		}
		t.Logf("%-34s %7d %7d %7d%s", n, s.total, s.matched, s.total-s.matched, flag)
	}
	t.Logf("%-34s %7d %7d %7d", "TOTAL", totTotal, totMatched, totTotal-totMatched)

	keys := make([]string, 0, len(missing))
	for k := range missing {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		if i >= 200 {
			t.Logf("... and %d more", len(keys)-200)
			break
		}
		t.Logf("UNMATCHED %dx %s", missing[k], k)
	}
}

func isMatched(compiled []*regexp.Regexp, text string) bool {
	for _, r := range compiled {
		if r.MatchString(text) {
			return true
		}
	}
	return false
}

// registeredStepPatterns scans every step file in the package for
// ctx.Step(`pattern`, ...) registrations.
func registeredStepPatterns(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var out []string
	re := regexp.MustCompile("ctx\\.Step\\(`(.+?)`\\s*,")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				out = append(out, m[1])
			}
		}
	}
	sort.Strings(out)
	return out
}
