package steps

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cucumber/godog"
	"github.com/cucumber/godog/colors"
)

var opts = godog.Options{
	Output: colors.Colored(os.Stdout),
	Format: "pretty",
	/* go test runs the package with CWD = tests/steps/, so the features live
	   one level up. The old value ("features") resolved from tests/ and only
	   ever worked under the godog CLI, which is not the runner that links
	   package steps — see tests/Makefile. */
	Paths: []string{repoFileUp("features")},
	/* Strict makes an undefined or pending step fail the run instead of being
	   counted and reported green. Without it the suite reported 255 scenarios
	   / 1310 steps all "undefined" and still exited 0, which is how the repo
	   came to have a BDD suite that asserted nothing. */
	Strict: true,
}

func init() {
	/* The pretty formatter prints every step, so a red run buries the summary
	   it is meant to explain. GODOG_FORMAT=progress gives the compact one. */
	if f := os.Getenv("GODOG_FORMAT"); f != "" {
		opts.Format = f
	}
	/* GODOG_OUTFILE=<path> writes the run to a file instead of stdout, so the
	   step list can be post-processed without colour codes in the way. The
	   path is relative to tests/steps/ (go test's CWD for this package). */
	if f := os.Getenv("GODOG_OUTFILE"); f != "" {
		if !filepath.IsAbs(f) {
			f = filepath.Join("..", f)
		}
		fh, err := os.Create(f)
		if err == nil {
			opts.Output = fh
		}
	}
	/* GODOG_TAGS="@kernel" selects scenarios the way the godog CLI's --tags
	   did; it is a cucumber tag expression, not a Go build tag. */
	if t := os.Getenv("GODOG_TAGS"); t != "" {
		opts.Tags = t
	}
	/* GODOG_PATHS is one or more feature files or feature directories, given
	   relative to this package's directory (tests/steps/, which is go test's
	   CWD for it), space or comma separated. It replaces Paths above.

	   The paths are used as given, not re-anchored at the repo root: godog
	   opens them through storage.FS, which falls back to os.Open and so
	   resolves against the process CWD. Anchoring at the repo root produced
	   "<root>/features/bridge.feature" and godog reported that as
	   `feature path ... is not available` even though the file was there --
	   the same shape of bug the repoFileUp comment above describes.

	   CI runs the non-kernel suite as several steps, one per feature group,
	   so a scenario that never returns starves only its own group and the
	   log names it. Run together the groups cover every feature file, which
	   the "Every feature file is covered by a BDD step" step in the workflow
	   enforces. */
	if p := os.Getenv("GODOG_PATHS"); p != "" {
		var paths []string
		for _, part := range strings.FieldsFunc(p, func(r rune) bool {
			return r == ' ' || r == ','
		}) {
			paths = append(paths, part)
		}
		if len(paths) > 0 {
			opts.Paths = paths
		}
	}
}

func TestFeatures(t *testing.T) {
	// GODOG_TAGS picks scenarios by tag (for example "@kernel" or
	// "~@kernel"), so CI can run the kernel module's scenarios on their own
	opts.Tags = os.Getenv("GODOG_TAGS")

	suite := godog.TestSuite{
		ScenarioInitializer: func(ctx *godog.ScenarioContext) {
			InitializeKernelScenario(ctx)
			InitializeKernelVersionScenario(ctx)
			InitializeBridgeScenario(ctx)
			InitializeBridgeVersionScenario(ctx)
			InitializeShimScenario(ctx)
			InitializeVaultScenario(ctx)
			InitializeRelayScenario(ctx)
			InitializeWindowsScenario(ctx)
			InitializeDarwinScenario(ctx)
			InitializeIPv6Scenario(ctx)
			InitializeFailureModeScenario(ctx)
			InitializeRuntimeIntegrityScenario(ctx)
			InitializeBehavioralNumberScenario(ctx)
			InitializeExtensionScenario(ctx)
			InitializeTPMPCRScenario(ctx)
			InitializePhase1Scenario(ctx)
			/*
			 * Last: relay's `the output includes "..."` must win the
			 * first-match against vault's identical regex, so
			 * relay.feature:64-66 read relay output.
			 */
			registerRelayOutputIncludes(ctx)
		},
		Options: &opts,
	}

	if suite.Run() != 0 {
		t.Fatal("non-zero status returned, failed to run feature tests")
	}
}
