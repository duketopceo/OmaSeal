//go:build !linux && !darwin

package main

import (
	"context"
	"fmt"
)

// Platforms without a lock-event mechanism report unavailable — the
// command exits nonzero and a supervisor's logs carry the reason (R4).
// Windows lock events would need a service-side WTS session watch; the
// engine has no presence there yet.
func watchLockEvents(context.Context, func(kind lockKind, reason string)) error {
	return fmt.Errorf("%w: unsupported OS", errLockwatchUnavailable)
}
