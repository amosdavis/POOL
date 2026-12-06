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
#   CURRENT (measured with Strict on, GOOS=windows, ~60s, 2026-12-06):
#     go test -count=1 ./steps/
#     -> 276 scenarios (245 passed, 31 failed, 0 undefined)
#     -> 1408 steps (1318 passed, 31 failed, 0 undefined, 59 skipped)
#     -> EXIT=1
#
# The pass/fail split moves by a scenario or two between runs because two steps
# race the environment: `a 257th TCP client attempts to connect` (the bridge
# backlog decides) and the relay's status exit code. The number that must not
# move is the undefined count: 0.
#
# Not every failure is a missing environment, which is what this file used to
# claim. Measured on the Linux runner (run 47644369850) five of the fourteen
# failures are steps that assert and lose: three @kernel scenarios whose module
# state the preceding group left behind, and two bridge scenarios that stop at
# the POOL_IOC_CONNECT gate before MAX_BRIDGES is ever reached. The other nine
# need a device node, a port, rmmod or dmesg this host does not have. Treat the
# split as a reference point rather than a golden number; the classification per
# platform lives in .github/workflows/behavioural-tests.yml, which is the file
# that changes when a cause changes.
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
