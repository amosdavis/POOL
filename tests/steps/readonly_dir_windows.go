//go:build windows

package steps

import (
	"fmt"
	"syscall"
)

/* fileAttributeReadOnly is FILE_ATTRIBUTE_READONLY from winbase.h. */
const fileAttributeReadOnly = 0x00000001

/* setReadOnlyBit marks dir read-only the way Windows spells it.
 *
 * The POSIX mode bits are not it, and neither is the attribute a partial fix:
 * the attribute blocks opening an existing file for write, but a *directory*
 * carrying it still accepts a create inside it (measured, against both
 * os.Chmod(0555) and SetFileAttributes). It is still set here, because it is
 * the platform's own spelling of the intent and it costs nothing.
 *
 * The attributes are read first and OR-ed in, because the bit is one of several
 * and SetFileAttributes replaces the whole set. */
func setReadOnlyBit(dir string) error {
	path, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	attrs, err := syscall.GetFileAttributes(path)
	if err != nil {
		return fmt.Errorf("read attributes of %s: %w", dir, err)
	}
	if err := syscall.SetFileAttributes(path, attrs|fileAttributeReadOnly); err != nil {
		return fmt.Errorf("set read-only on %s: %w", dir, err)
	}
	return nil
}
