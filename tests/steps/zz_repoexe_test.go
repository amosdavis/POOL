package steps

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

/* TestRepoExeResolvesTheBuiltTool pins what the suite actually execs.
 *
 * Several scenarios fail with "Cannot open /dev/pool" from a binary that was
 * just rebuilt in-tree, which is only possible if repoExe resolved somewhere
 * else. Printing the resolved path and running it once turns that guess into a
 * fact. */
func TestRepoExeResolvesTheBuiltTool(t *testing.T) {
	for _, rel := range []string{"vault/pool_vault", "relay/pool_relay",
		"bridge/pool_bridge"} {
		got := repoExe(rel)
		info, err := os.Stat(got)
		if err != nil {
			t.Errorf("repoExe(%q) = %s: %v", rel, got, err)
			continue
		}
		if info.IsDir() {
			t.Errorf("repoExe(%q) = %s is a directory", rel, got)
			continue
		}
		/* The resolved file must be inside the repo, not a $PATH shadow. */
		abs, _ := filepath.Abs(got)
		root, _ := filepath.Abs(repoRoot())
		rel2, err := filepath.Rel(root, abs)
		if err != nil || len(rel2) >= 3 && (rel2[:3] == "..\\" || rel2[:2] == "../") {
			t.Logf("repoExe(%q) = %s (OUTSIDE repo root %s)", rel, got, root)
			continue
		}
		out, runErr := exec.Command(got, "status").CombinedOutput()
		t.Logf("repoExe(%q) = %s  runErr=%v  firstLine=%q",
			rel, got, runErr, firstLine(string(out)))
	}
}

func firstLine(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' || s[i] == '\r' {
			return s[:i]
		}
	}
	return s
}