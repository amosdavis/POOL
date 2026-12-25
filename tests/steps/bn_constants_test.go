package steps

// The reference digests exist in four places: the module compiles two of
// them in as bytes (pool_crypto_bn_digest_check) and checks its own HKDF
// against the RFC 5869 output (pool_crypto_selftest_hkdf);
// spec/BEHAVIORAL_NUMBERS.md §4 prints them; the CI attestation job passes
// them to the reference tool, which computes them with Go's crypto
// (.github/workflows/attestation.yml); behavioral_number.feature checks the
// tool against them. This test is what makes those one set of values: the
// tool is pinned to the spec by the feature and CI, and the module is pinned
// to the spec here. None of it says anything about a running module; that
// is what the module's own checks are for.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// cByteArray returns the bytes of "static const uint8_t <name>[N] = { ... };"
// inside src.
func cByteArray(src, name string) ([]byte, error) {
	re := regexp.MustCompile(`(?s)\b` + regexp.QuoteMeta(name) + `\[\d+\]\s*=\s*\{(.*?)\};`)
	m := re.FindStringSubmatch(src)
	if m == nil {
		return nil, fmt.Errorf("no byte array %s", name)
	}
	var out []byte
	for _, h := range regexp.MustCompile(`0x([0-9a-fA-F]{2})`).FindAllStringSubmatch(m[1], -1) {
		b, _ := hex.DecodeString(h[1])
		out = append(out, b[0])
	}
	return out, nil
}

// specBN returns the "Behavioral Number:" value of the §4 subsection whose
// heading starts with heading.
func specBN(spec, heading string) (string, error) {
	i := strings.Index(spec, "### "+heading)
	if i < 0 {
		return "", fmt.Errorf("spec has no section %q", heading)
	}
	m := regexp.MustCompile(`Behavioral Number:\s*([0-9a-f]{64})`).FindStringSubmatch(spec[i:])
	if m == nil {
		return "", fmt.Errorf("section %q has no Behavioral Number", heading)
	}
	return m[1], nil
}

func TestModuleReferenceDigestsMatchSpec(t *testing.T) {
	crypto, err := repoReadFile("linux", "pool_crypto.c")
	if err != nil {
		t.Fatal(err)
	}
	specB, err := repoReadRepoFile("spec/BEHAVIORAL_NUMBERS.md")
	if err != nil {
		t.Fatal(err)
	}
	ciB, err := repoReadRepoFile(".github/workflows/attestation.yml")
	if err != nil {
		t.Fatal(err)
	}
	src, spec, ci := string(crypto), string(specB), string(ciB)

	ciBN := map[string]string{}
	for _, m := range regexp.MustCompile(`--verify\s+([0-9a-f]{64})\s*\\?\s*\n?\s*(hmac|aead|hkdf|ecdh)`).FindAllStringSubmatch(ci, -1) {
		ciBN[m[2]] = m[1]
	}

	cases := []struct {
		prim, heading, array string
		hashed               bool // the array is the output, not its digest
	}{
		{"hmac", "4.1 ", "hmac_ref", false},
		{"aead", "4.2 ", "aead_ref", false},
		{"hkdf", "4.3 ", "okm_ref", true},
	}
	for _, c := range cases {
		want, err := specBN(spec, c.heading)
		if err != nil {
			t.Fatalf("%s: %v", c.prim, err)
		}
		b, err := cByteArray(src, c.array)
		if err != nil {
			t.Fatalf("%s: linux/pool_crypto.c: %v", c.prim, err)
		}
		if c.hashed {
			d := sha256.Sum256(b)
			b = d[:]
		}
		if got := hex.EncodeToString(b); got != want {
			t.Errorf("%s: linux/pool_crypto.c %s gives %s, spec §%s says %s",
				c.prim, c.array, got, strings.TrimSpace(c.heading), want)
		}
		if ciBN[c.prim] != want {
			t.Errorf("%s: attestation.yml verifies %q, spec says %s", c.prim, ciBN[c.prim], want)
		}
	}
	// X25519 has no constant in the module; CI and the spec still agree.
	if want, err := specBN(spec, "4.4 "); err != nil {
		t.Fatal(err)
	} else if ciBN["ecdh"] != want {
		t.Errorf("ecdh: attestation.yml verifies %q, spec says %s", ciBN["ecdh"], want)
	}
}
