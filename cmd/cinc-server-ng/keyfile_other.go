//go:build !unix

package main

import (
	"fmt"
	"io"
	"os"
)

// openKeyFile refuses a file that exists: who put it there cannot be checked.
func openKeyFile(path string, _ []int) (io.ReadCloser, error) {
	if _, err := os.Lstat(path); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("%s exists, and who owns it cannot be checked on this system", path)
}
