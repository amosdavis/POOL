package steps

import "testing"

/* TestVaultOtherNodeIsWellFormed: the address the deny scenario's rule names
 * must pass pool_vault's checksum check, or the server refuses the rule and
 * the scenario tests a usage error instead of a refused peer. The expected
 * value was computed apart from vaultOtherNode, with the same zlib CRC-32
 * common/pool_ident.c's pool_ident_crc32 uses. */
func TestVaultOtherNodeIsWellFormed(t *testing.T) {
	const want = "0102000000000000000000000000000000000000eeeeeeeeeeeeeeee30218f9f"
	if got := vaultOtherNode(); got != want {
		t.Fatalf("vaultOtherNode() = %s, want %s", got, want)
	}
}
