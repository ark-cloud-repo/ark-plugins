//go:build linux

package main

import (
	"fmt"
	"syscall"
)

func ensureListeningSocket(fd int) error {
	val, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
	if err != nil {
		return fmt.Errorf("fd %d socket check failed: %w", fd, err)
	}
	if val == 0 {
		return fmt.Errorf("fd %d is not a listening socket", fd)
	}
	return nil
}
