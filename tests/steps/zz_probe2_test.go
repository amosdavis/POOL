package steps

import (
	"strings"
	"testing"
)

var traceSrcLen int
var traceHasCR bool
var traceFirstParen int
var traceRealLen int
var traceRealAt int

func TestDefBodyEndProbe(t *testing.T) {
	cases := []struct{ rel, fn string }{
		{"driver/pool_km_main.c", "PoolDriverUnload"},
		{"driver/pool_km_main.c", "PoolDeviceControl"},
		{"driver/pool_km_wfp.c", "wfp_stream_classify"},
		{"driver/pool_km_session.c", "pool_km_rx_enqueue"},
		{"driver/pool_km_session.c", "pool_km_hs_replay"},
		{"driver/pool_km_session.c", "pool_km_text_hash"},
		{"driver/pool_km_session.c", "pool_km_integrity_tick"},
		{"driver/pool_km_session.c", "pool_km_journal_add"},
		{"driver/pool_km_session.c", "pool_km_journal_publish"},
		{"pool_win_platform.c", "pool_win_crypto_rng_failures"},
	}
	rtKDefTrace = func(fn string, at, length int) {
		t.Logf("TRACE %-32s at=%-7d len=%d srcLen=%d hasCR=%v firstParen=%d",
			fn, at, length, traceSrcLen, traceHasCR, traceFirstParen)
	}
	for _, c := range cases {
		b, err := repoReadFile("windows", c.rel)
		if err != nil {
			t.Fatalf("%s: %v", c.rel, err)
		}
		src := string(b)
		n := strings.Index(src, c.fn+"(")
		if n < 0 {
			t.Logf("%-30s not present", c.fn)
			continue
		}
		traceSrcLen = len(src)
		traceHasCR = strings.ContainsRune(src, '\r')
		traceFirstParen = strings.Index(src[n:], "(") + n
		// The real definition, found by scanning every occurrence the way
		// rtKDefBody does, so "expectedLen" is measured against the same rule
		// rather than against whichever occurrence happens to come first.
		if body, derr := rtKDefBody(src, c.fn); derr == nil {
			traceRealLen = len(body)
			traceRealAt = strings.Index(src, body)
		} else {
			traceRealLen = -1
			traceRealAt = -1
		}
		p := n
		depth := 0
		closeIdx := -1
		for i := p; i < len(src); i++ {
			if src[i] == '(' {
				depth++
			} else if src[i] == ')' {
				depth--
				if depth == 0 {
					closeIdx = i
					break
				}
			}
		}
		if closeIdx < 0 {
			t.Logf("%-30s paren never closes", c.fn)
			continue
		}
		o := strings.Index(src[closeIdx+1:], "\n{")
		if o < 0 {
			t.Logf("%-30s no brace after the parameter list (next 40 = %q)",
				c.fn, src[closeIdx+1:closeIdx+41])
			continue
		}
		e := strings.Index(src[closeIdx+1+o:], "\n}")
		if e < 0 {
			t.Logf("%-30s no closing brace at all", c.fn)
			continue
		}
		t.Logf("%-30s firstOccurrenceLen=%-6d realLen=%-6d realAt=%d",
			c.fn, closeIdx+3+o+e-n, traceRealLen, traceRealAt)
		t.Logf("    brace-ctx=%q end-ctx=%q",
			src[closeIdx-1:closeIdx+1+o+3],
			src[closeIdx+1+o+e-2:closeIdx+1+o+e+3])
		body, err := rtKBody(src, c.fn)
		if err != nil {
			t.Logf("    rtKBody ERR %v", err)
			continue
		}
		t.Logf("    rtKBody len=%d", len(body))
	}
}
