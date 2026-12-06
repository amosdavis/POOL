package steps

import (
	"strings"
	"testing"
)

// TestRtkDefBodySelectsDefinitions pins the invariant that rtKDefBody returns
// the body of a *definition*, never of a call site.
//
// pool_km_journal_add is called eleven times in pool_km_session.c above its
// definition at line 385, so a rule that takes the first occurrence, the last
// occurrence, or the longest match all pick a call. RT-K08 then asserted that
// the selected body "does not hash the chain" about pool_km_stop_listen —
// 160 lines below the real definition, which does call pool_win_sha256_iov.
//
// Each case asserts on a statement only the definition has, so the test fails
// if any of these regress to a call site.
func TestRtkDefBodySelectsDefinitions(t *testing.T) {
	cases := []struct {
		rel, fn string
		// mustContain is a statement only the definition has.
		mustContain []string
		// mustNotContain is what a neighbouring function's body has instead.
		mustNotContain []string
	}{
		{
			rel: "driver/pool_km_session.c", fn: "pool_km_journal_add",
			mustContain: []string{"pool_win_sha256_iov", "journal_lock", "journal_total++"},
			// pool_km_stop_listen's body, which the last call site's
			// enclosing `\n}` used to yield.
			mustNotContain: []string{"pool_wsk_release"},
		},
		{
			rel: "driver/pool_km_session.c", fn: "pool_km_integrity_tick",
			mustContain: []string{"pool_ct_eq"},
		},
		// RT-K08's own subject. pool_km_journal_publish is *called* at line 573
		// and *defined* at 452, so the call site is the later occurrence and
		// "last survivor wins" would have selected it. Its body is also the one
		// thing a step asserts on that neither occurrence shares: the
		// pool_km_notice that publishes the chain head.
		{
			rel: "driver/pool_km_session.c", fn: "pool_km_journal_publish",
			mustContain: []string{"pool_km_notice", "journal_head"},
			mustNotContain: []string{"pool_wsk_release"},
		},
		{
			rel: "driver/pool_km_main.c", fn: "PoolDriverUnload",
			mustContain: []string{"unloading", "pool_km_crypto_cleanup"},
		},
		{
			rel: "driver/pool_km_main.c", fn: "PoolDeviceControl",
			mustContain: []string{"IOCTL"},
		},
		{
			rel: "driver/pool_km_wfp.c", fn: "wfp_stream_classify",
			mustContain: []string{"FWPS"},
		},
		{
			rel: "pool_win_platform.c", fn: "pool_win_crypto_rng_failures",
			mustContain: []string{"rng_failures"},
		},
	}
	for _, c := range cases {
		data, err := repoReadFile("windows", c.rel)
		if err != nil {
			t.Fatalf("%s: %v", c.rel, err)
		}
		body, err := rtKDefBody(string(data), c.fn)
		if err != nil {
			t.Errorf("%s: %s not found: %v", c.rel, c.fn, err)
			continue
		}
		for _, want := range c.mustContain {
			if !strings.Contains(body, want) {
				t.Errorf("%s: %s body (%d bytes) lacks %q — the wrong "+
					"occurrence was selected", c.rel, c.fn, len(body), want)
			}
		}
		for _, unwanted := range c.mustNotContain {
			if strings.Contains(body, unwanted) {
				t.Errorf("%s: %s body contains %q, which belongs to another "+
					"function — a call site was selected", c.rel, c.fn, unwanted)
			}
		}
	}
}

// TestRtkDefBodyRejectsPrototypes pins the other half: a declaration in a
// header ends in ";" and must not be mistaken for a body.
func TestRtkDefBodyRejectsPrototypes(t *testing.T) {
	data, err := repoReadFile("windows", "driver/pool_km_internal.h")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	body, err := rtKDefBody(string(data), "pool_km_journal_add")
	if err != nil {
		// The header declares it and the .c defines it, so "not found" in the
		// header alone is an acceptable answer. What must not happen is a
		// prototype coming back as a body.
		t.Logf("header: %v", err)
		return
	}
	if strings.HasSuffix(strings.TrimRight(body, " \t\r\n"), ";") {
		t.Errorf("header yielded a prototype as a body: %q", clip(body, 60))
	}
}

// clip truncates s to n characters for a message, escaping newlines.
func clip(s string, n int) string {
	s = strings.ReplaceAll(s, "\r", "\\r")
	s = strings.ReplaceAll(s, "\n", "\\n")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}