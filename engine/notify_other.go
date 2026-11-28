//go:build !linux

package main

// defaultUnlockNotify is a no-op off Linux; the prompt is the approval.
func defaultUnlockNotify(title, body string) error { return nil }
