package steps

import (
	"strings"
	"testing"
)

func TestRTKProbe(t *testing.T) {
	read := func(rel string) string {
		b, err := repoReadFile("windows", rel)
		if err != nil {
			t.Logf("read windows/%s: %v", rel, err)
			return ""
		}
		return string(b)
	}
	dump := func(rel, fn string, tokens []string) {
		src := read(rel)
		body, err := rtKBody(src, fn)
		if err != nil {
			t.Logf("%-26s %-30s ERR %v", rel, fn, err)
			return
		}
		t.Logf("=== %s / %s  len=%d ===", rel, fn, len(body))
		for _, ln := range strings.Split(body, "\n") {
			trim := strings.TrimSpace(ln)
			if trim == "" || strings.HasPrefix(trim, "/*") ||
				strings.HasPrefix(trim, "*") || strings.HasPrefix(trim, "//") {
				continue
			}
			if len(trim) > 94 {
				trim = trim[:94] + "..."
			}
			t.Logf("   | %s", trim)
		}
		for _, w := range tokens {
			if i := strings.Index(body, w); i >= 0 {
				t.Logf("   TOKEN %-42s @ %d", w, i)
			}
		}
	}
	dump("driver/pool_km_main.c", "PoolDriverUnload",
		[]string{"unloading", "open_count", "irp_users", "pool_km_wfp_cleanup",
			"pool_km_sessions_cleanup", "pool_wsk_cleanup", "pool_km_crypto_cleanup",
			"IoDeleteDevice"})
	dump("driver/pool_km_main.c", "PoolDeviceControl",
		[]string{"inLen", "outLen", "EMSGSIZE", "STATUS_BUFFER_TOO_SMALL",
			"DO_BUFFERED_IO"})
	dump("driver/pool_km_wfp.c", "wfp_stream_classify",
		[]string{"FWPS_STREAM_ACTION_DROP_CONNECTION", "case POOL_KM_FLOW_PERMIT",
			"flow_ctx != 0 && flow_ctx != POOL_WFP_REJECT"})
	dump("driver/pool_km_session.c", "pool_km_rx_enqueue",
		[]string{"POOL_RX_SESS_MAX_BYTES"})
	dump("driver/pool_km_session.c", "pool_km_hs_replay",
		[]string{"NOSPC", "CONNRESET", "evict"})
	dump("driver/pool_km_session.c", "pool_km_text_hash",
		[]string{"IMAGE_SCN_MEM_EXECUTE", "IMAGE_SCN_MEM_DISCARDABLE",
			"pool_win_sha256_iov"})
	dump("driver/pool_km_session.c", "pool_km_integrity_tick",
		[]string{"pool_km_text_hash", "pool_km_integrity_fail", "pool_ct_eq",
			"memcmp(h,", "pool_win_crypto_rng_failures"})
	dump("driver/pool_km_session.c", "pool_km_journal_add",
		[]string{"pool_win_sha256_iov", "goto", "if ("})
	dump("driver/pool_km_session.c", "pool_km_journal_publish",
		[]string{"pool_km_notice", "DbgPrint"})
	dump("pool_win_platform.c", "pool_win_crypto_rng_failures",
		[]string{"InterlockedExchange", "InterlockedCompareExchange"})
}
