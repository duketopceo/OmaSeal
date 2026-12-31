package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// RotationFlag marks a stored secret as needing rotation — e.g. an agent saw
// the value leak into a log, a transcript, or a file it should not have been
// written to. The flag is metadata only; it never blocks reads, because the
// caller may need the (still valid) old value to finish its work. Instead
// every read surface alerts: `get`/`resolve` print a stderr warning, `list`
// marks the row, and MCP reads append a warning block agents cannot miss.
// `set` clears the flag — storing a new value is the rotation.
type RotationFlag struct {
	Reason    string    `json:"reason,omitempty"`
	FlaggedAt time.Time `json:"flagged_at"`
	FlaggedBy string    `json:"flagged_by,omitempty"`
}

// flagsPath resolves the flag store beside the omaseal log file in the state
// dir. Flags live outside the keyring on purpose: flagging must not require
// unlocking a collection, and the file survives backend migration.
func flagsPath() (string, error) {
	dir, err := ensureLogDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "flags.json"), nil
}

// flagsFile is the seam tests substitute.
var flagsFile = flagsPath

func loadFlags() (map[string]RotationFlag, error) {
	path, err := flagsFile()
	if err != nil {
		return nil, err
	}
	return loadMapFile[RotationFlag](path, true, false)
}

func saveFlags(flags map[string]RotationFlag) error {
	path, err := flagsFile()
	if err != nil {
		return err
	}
	return saveMapFile(path, flags)
}

// updateFlags serializes a load-modify-save cycle behind a flock on
// flags.json.lock — the same pattern the log chain uses. Without it two
// concurrent flag/unflag commands each save a full replacement map and the
// later writer silently discards the earlier one's change.
func updateFlags(mut func(map[string]RotationFlag)) error {
	return updateLockedMap(flagsFile, true, "flags file", mut)
}

// FlagRotation marks a secret for rotation. The secret must exist — flagging
// a typo'd name would leave the warning pointing at nothing.
func FlagRotation(service, account, reason, flaggedBy string) error {
	if flaggedBy == "" {
		flaggedBy = "cli"
	}
	items, err := listItems(service, "")
	if err != nil {
		return err
	}
	found := false
	for _, it := range items {
		if it.Service == service && it.Account == account {
			found = true
			break
		}
	}
	if !found {
		return newError("not_found", "omaseal set "+service+" "+account,
			fmt.Errorf("no secret stored for %s/%s", service, account))
	}
	return updateFlags(func(flags map[string]RotationFlag) {
		setStatEntry(flags, service, account, RotationFlag{
			Reason:    reason,
			FlaggedAt: time.Now().UTC(),
			FlaggedBy: flaggedBy,
		})
	})
}

// UnflagRotation clears a rotation flag. A missing flag is not an error —
// the end state is identical.
func UnflagRotation(service, account string) error {
	return updateFlags(func(flags map[string]RotationFlag) {
		deleteStatEntry(flags, service, account)
	})
}

// RotationFlagFor returns the flag for one secret, or nil.
func RotationFlagFor(service, account string) *RotationFlag {
	flags, err := loadFlags()
	if err != nil {
		return nil
	}
	if f, ok := lookupStatEntry(flags, service, account); ok {
		flag := f
		return &flag
	}
	return nil
}

// rotationWarning is the alert text read surfaces emit for flagged secrets.
// Stderr/content-block placement keeps secret values themselves clean.
func rotationWarning(service, account string) string {
	f := RotationFlagFor(service, account)
	if f == nil {
		return ""
	}
	msg := fmt.Sprintf("warning: %s/%s is flagged for rotation (flagged %s by %s)",
		service, account, f.FlaggedAt.Format("2006-01-02"), f.FlaggedBy)
	if f.Reason != "" {
		msg += ": " + f.Reason
	}
	return msg
}

// warnIfFlagged prints the rotation alert to stderr — callers that stream
// the secret on stdout keep it parseable.
func warnIfFlagged(service, account string) {
	if msg := rotationWarning(service, account); msg != "" {
		fmt.Fprintln(os.Stderr, msg)
	}
}
