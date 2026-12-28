package main

import (
	"errors"
	"testing"
)

// disableAutoTest stubs the save-time validator for tests that exercise save
// behavior rather than validation. It returns an error so autoTestAfterSave
// yields no notice.
func disableAutoTest(t *testing.T) {
	t.Helper()
	old := autoTestSecret
	autoTestSecret = func(string, string, string) (TestResult, error) {
		return TestResult{}, errors.New("auto-test disabled in test")
	}
	t.Cleanup(func() { autoTestSecret = old })
}
