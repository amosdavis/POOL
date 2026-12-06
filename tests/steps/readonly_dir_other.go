//go:build !windows

package steps

/* setReadOnlyBit is the Windows-only attribute helper. Every other GOOS marks a
 * directory read-only with the mode bits alone — 0555 is enough there, and
 * open(O_CREAT) inside it fails with EACCES — so the body is never called and
 * needs no platform type. */
func setReadOnlyBit(dir string) error {
	return nil
}
