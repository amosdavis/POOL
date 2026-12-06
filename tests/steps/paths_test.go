package steps

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRepoRootResolution pins the two path helpers every step goes through.
// They exist because go test runs a package with CWD = the package directory
// while the godog CLI runs with CWD = tests/, and a relative path that resolves
// under one runner silently fails under the other. That is how the extension
// steps came to report "missing extension file" for a file that was there, and
// how pool_bridge came to be looked for one directory too high.
func TestRepoRootResolution(t *testing.T) {
	root := repoRoot()
	if _, err := os.Stat(filepath.Join(root, "linux")); err != nil {
		t.Fatalf("repoRoot() = %q, but %s/linux is missing: %v", root, root, err)
	}
	if _, err := os.Stat(filepath.Join(root, "tests")); err != nil {
		t.Fatalf("repoRoot() = %q has no tests/ dir: %v", root, err)
	}

	// repoFile is repository-root relative.
	if _, err := os.Stat(repoFile("extension/manifest.json")); err != nil {
		t.Errorf("repoFile(extension/manifest.json) = %q: %v", repoFile("extension/manifest.json"), err)
	}
	if _, err := os.Stat(repoFile("linux/pool_net.c")); err != nil {
		t.Errorf("repoFile(linux/pool_net.c) = %q: %v", repoFile("linux/pool_net.c"), err)
	}

	// repoFileUp is tests/-relative: the directory that holds both the feature
	// files and the extension harness.
	harness := repoFileUp("extension-test-harness.mjs")
	if _, err := os.Stat(harness); err != nil {
		t.Errorf("repoFileUp(extension-test-harness.mjs) = %q: %v", harness, err)
	}
	if _, err := os.Stat(repoFileUp("features/bridge.feature")); err != nil {
		t.Errorf("repoFileUp(features/bridge.feature) = %q: %v",
			repoFileUp("features/bridge.feature"), err)
	}

	// The same directory reached from the package's own CWD must agree.
	feats, err := filepath.Glob(filepath.Join("..", "features", "*.feature"))
	if err != nil || len(feats) == 0 {
		t.Fatalf("../features/*.feature from the package dir: %d files, %v", len(feats), err)
	}
	testsDir := filepath.Dir(feats[0])
	_ = testsDir
	if _, err := os.Stat(filepath.Join(testsDir, "..", "extension-test-harness.mjs")); err != nil {
		t.Errorf("the features directory holds no harness: %v", err)
	}
	if _, err := os.Stat(filepath.Join(testsDir, "..", "Makefile")); err != nil {
		t.Errorf("the features directory holds no Makefile: %v", err)
	}
}
