//go:build !linux

package main

func ensureListeningSocket(_ int) error {
	return nil
}
