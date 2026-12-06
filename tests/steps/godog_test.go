package steps

import (
	"os"
	"path/filepath"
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
