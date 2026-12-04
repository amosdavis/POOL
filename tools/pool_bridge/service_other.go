//go:build !windows

package main

import "errors"

func isWindowsService() bool {
	return false
}

func runAsWindowsService(*bridgeConfig) error {
	return errors.New("--service is only supported on Windows")
}
