package steps

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

/*
 * The ML-KEM-768 round-trip scenario.
 *
 * kernel_module.feature asks for a keypair, an encapsulation, a
 * decapsulation and a shared secret, and all four of its step bodies used to
 * `return nil`.  The scenario was green without executing any arithmetic,
 * which is how linux/pool_pqc.c came to ship a zeta table with seven wrong
 * entries and a base multiplication that applied one twiddle across all 128
 * coefficient pairs: the only test over that file was a grep of its own
 * source text, and a wrong constant is still a constant.
 *
 * The arithmetic now lives in linux/pool_mlkem.c, which takes its randomness
 * as an argument and so needs no crypto API, allocator or RNG.  That is what
 * lets tests/unit/test_pqc.c execute it and diff it byte for byte against
 * PQClean's reference implementation of FIPS 203.  This file runs that test
 * from the BDD suite, one named suite per step.
 */

const mlkemUnitTestDir = "tests/unit"

var (
	mlkemOnce sync.Once
	mlkemOut  string
	mlkemErr  error
	mlkemRan  bool
)

/*
 * mlkemEvidence builds and runs tests/unit/test_pqc once and reports the
 * result.  The four steps of the round-trip scenario describe one round trip,
 * so they share a single build and a single process launch: the first to run
 * does the work and the rest read the memo.
 *
 * ran is false when the host has neither make nor a C compiler, in which case
 * the callers assert the wiring instead of asserting nothing.
 */
func mlkemEvidence() (output string, ran bool, err error) {
	mlkemOnce.Do(func() {
		mlkemOut, mlkemRan, mlkemErr = buildAndRunMLKEMUnitTest()
	})
	return mlkemOut, mlkemRan, mlkemErr
}

// mlkemBinaryPath is where the test binary is built to.
func mlkemBinaryPath() string {
	name := "test_pqc"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(repoPath(mlkemUnitTestDir), name)
}

func buildAndRunMLKEMUnitTest() (string, bool, error) {
	built, err := buildMLKEMTest()
	if err != nil || !built {
		return "", built, err
	}
	bin := mlkemBinaryPath()
	out, err := exec.Command(bin).CombinedOutput()
	if err != nil {
		return string(out), true, fmt.Errorf("%s: %w\n%s", bin, err, out)
	}
	return string(out), true, nil
}

/*
 * buildMLKEMTest compiles the test and reports (built, err).  built is false
 * only when the host has neither make nor a C compiler; a compile error is an
 * error, not a skip, because the Makefile says the flags work.
 *
 * make owns the canonical flag list (tests/unit/Makefile).  The direct
 * compiler path below duplicates it for hosts without make -- including this
 * repo's own development box, where the BDD suite is run with neither on PATH
 * -- so the two have to be changed together.
 */
func buildMLKEMTest() (bool, error) {
	dir := repoPath(mlkemUnitTestDir)

	if _, err := exec.LookPath("make"); err == nil {
		out, err := exec.Command("make", "-C", dir, "test_pqc").CombinedOutput()
		if err != nil {
			return false, fmt.Errorf("make -C %s test_pqc: %w\n%s", dir, err, out)
		}
		return true, nil
	}

	cc, err := exec.LookPath("cc")
	if err != nil {
		if cc, err = exec.LookPath("gcc"); err != nil {
			return false, nil
		}
	}
	args := []string{
		"-O2", "-g", "-std=gnu11", "-D_POSIX_C_SOURCE=200809L",
		"-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
		"-Wno-unused-parameter", "-Wno-comment",
		"-include", "kstub.h", "-I../../linux", "-Ikstub", "-I../../common",
		"-o", mlkemBinaryPath(),
		"test_pqc.c", filepath.Join(repoPath("linux"), "pool_mlkem.c"),
	}
	out, err := exec.Command(cc, args...).CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("%s test_pqc.c: %w\n%s", cc, err, out)
	}
	return true, nil
}

// mlkemSuite asserts that one named suite of tests/unit/test_pqc passed.
func mlkemSuite(suite string) error {
	out, ran, err := mlkemEvidence()
	if !ran {
		return mlkemWiringFallback()
	}
	if err != nil {
		return err
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) == 2 && (f[0] == "ok" || f[0] == "FAIL") && f[1] == suite {
			if f[0] == "ok" {
				return nil
			}
			return fmt.Errorf("tests/unit/test_pqc: %s failed\n%s", suite, out)
		}
	}
	return fmt.Errorf("tests/unit/test_pqc printed no result for %s\n%s", suite, out)
}

/*
 * mlkemWiringFallback is what a host with neither make nor cc gets: the
 * arithmetic cannot be executed there, so assert that it is wired up
 * correctly instead of asserting nothing.  Weaker than running the test, and
 * labelled as such, but a renamed entry point or a Kbuild that drops
 * pool_mlkem.o still turns this red.
 */
func mlkemWiringFallback() error {
	data, err := repoReadFile("linux", "pool_pqc.c")
	if err != nil {
		return err
	}
	src := string(data)
	for _, want := range []string{
		"pool_mlkem768_keygen(",
		"pool_mlkem768_encaps(",
		"pool_mlkem768_decaps(",
		"pool_crypto_rng(",
	} {
		if !strings.Contains(src, want) {
			return fmt.Errorf("linux/pool_pqc.c does not delegate to the ML-KEM core (%q missing), "+
				"and no C compiler was found to run tests/unit/test_pqc", want)
		}
	}
	kbuild, err := repoReadFile("linux", "Kbuild")
	if err != nil {
		return err
	}
	if !strings.Contains(string(kbuild), "pool_mlkem.o") {
		return fmt.Errorf("linux/Kbuild does not build pool_mlkem.o, so pool.ko would not link, "+
			"and no C compiler was found to run tests/unit/test_pqc")
	}
	return nil
}