//go:build windows

package main

import "os"

// Windows ACLs do not map to a POSIX owner uid; the mode check in
// readOperatorsFile is skipped there too.
func fileOwnerUID(os.FileInfo) int { return -1 }
