//go:build windows

package portable

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// hardenSystemDataDir replaces the inherited ACL of the service data directory
// (under %ProgramData%, which grants every user write access by default) with a
// protected one: SYSTEM and Administrators full control, Users read/execute only.
// Without it a standard user could replace config.toml or history.db that the
// SYSTEM service trusts.
func hardenSystemDataDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	err = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		return fmt.Errorf("set ACL on %s: %w", dir, err)
	}
	return nil
}
