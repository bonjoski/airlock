//go:build !unix

package scratch

import "os"

func isOwnedByCurrentUser(info os.FileInfo) bool {
	return info != nil
}
