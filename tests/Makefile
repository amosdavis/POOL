.PHONY: test deps clean coverage kstub-syntax
.PHONY: test-kernel test-bridge test-shim test-vault test-relay test-extension

# The runner is `go test`, not the godog CLI.
#
# The steps live in package steps and are registered by steps/godog_test.go
# through a godog.TestSuite, so only `go test` links them. The old target ran
# `go run github.com/cucumber/godog/cmd/godog@v0.14.1 --format pretty
# ./features/`, which never links package steps: it found 255 scenarios and
# 1310 steps, called every one of them undefined, and still exited 0 — a job
# that asserts nothing.
#
# steps/godog_test.go now sets Strict, so an undefined or pending step fails
# the run instead of being counted and reported green.
#
#   CURRENT (measured with Strict on, GOOS=windows, ~60s):
#     go test -count=1 ./steps/
#     -> 271 scenarios (231-237 passed, 34-40 failed, 0 undefined)
#     -> 1378 steps (1239-1272 passed, 34-40 failed, 0 undefined, 72-99 skipped)
#     -> EXIT=1
#
# The pass/fail split moves by a scenario or two between runs because two steps
# race the environment: `a 257th TCP client attempts to connect` (the bridge
# backlog decides) and the relay's status exit code. The number that must not
# move is the undefined count: 0.
#
# None of the failures is a step that asserts and loses; every one is a step
# that needs a process, a device node or a port this host does not have. See
# the classification in .github/workflows/behavioural-tests.yml.
#
# Set GODOG_FORMAT=progress for the compact summary; the default pretty
# formatter prints every step, which buries the summary a red run needs to
# explain itself.
GODOG := go test -count=1 ./steps/

deps:
	go mod tidy

test: deps
	$(GODOG)

# Per-suite runs select scenarios with a cucumber tag expression via
# GODOG_TAGS. They still run `go test`, so they still link package steps.
test-kernel:
	GODOG_TAGS="@kernel" $(GODOG)

test-bridge:
	GODOG_TAGS="@bridge or @bridge_version" $(GODOG)

test-shim:
	GODOG_TAGS="@shim" $(GODOG)

test-vault:
	GODOG_TAGS="@vault" $(GODOG)

test-relay:
	GODOG_TAGS="@relay" $(GODOG)

test-extension:
	GODOG_TAGS="@extension" $(GODOG)

# Per-feature step coverage: how many of each feature's step lines have a
# registered step definition. This is the report behind the "0 undefined"
# target — godog's own summary counts pickle steps, so it cannot say which
# feature a step belongs to.
coverage:
	GODOG_COVERAGE=1 go test -count=1 -run TestStepCoverage -v ./steps/

# Syntax-check the module's translation units against the approximated kernel
# API in unit/kstub.h. See the kstub-syntax target in unit/Makefile for why
# this is not part of `make test`.
kstub-syntax:
	$(MAKE) -C unit kstub-syntax

clean:
	go clean -testcache
