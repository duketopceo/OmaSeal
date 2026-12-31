package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	ss "github.com/zalando/go-keyring/secret_service"
)

// skipIfSelfProviderLocked skips keyring-compat tests when omaseal itself
// owns org.freedesktop.secrets but its collection is locked for this
// process. In that state the legacy client path cannot complete Unlock —
// the failures exercise our own provider, not gnome-keyring. When the vault
// is unlocked the tests run through the live provider, which is better
// coverage than a skip (it dogfoods the provider end-to-end).
func skipIfSelfProviderLocked(t *testing.T) {
	t.Helper()
	conn, err := svcConnectAmbient()
	if err != nil {
		return // no bus — let the test surface its own failure
	}
	defer conn.Close()
	ours, _, _ := svcOwnerIsOurs(conn)
	if !ours {
		return
	}
	var v dbus.Variant
	err = conn.Object(svcBusName, svcCollectionPath()).
		Call("org.freedesktop.DBus.Properties.Get", 0,
			"org.freedesktop.Secret.Collection", "Locked").Store(&v)
	if err != nil {
		t.Skipf("omaseal owns %s; collection Locked state unreadable (%v)", svcBusName, err)
	}
	if locked, _ := v.Value().(bool); locked {
		t.Skip("omaseal owns org.freedesktop.secrets and the vault is locked — `omaseal agent unlock`, then rerun")
	}
}

func randomName(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("failed to read random bytes: %v", err)
	}
	return "test-omaseal-" + hex.EncodeToString(b)
}

func TestKeyringRoundTrip(t *testing.T) {
	skipIfSelfProviderLocked(t)
	service := randomName(t)
	account := randomName(t)
	secret := randomName(t)

	if err := Set(service, account, secret); err != nil {
		t.Fatalf("Set failed: %v", err)
	}
	t.Cleanup(func() { _ = Delete(service, account) })

	got, err := Get(service, account)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if got != secret {
		t.Fatalf("Get returned %q, want %q", got, secret)
	}

	items, err := List(service)
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	found := false
	for _, it := range items {
		if it.Service == service && it.Account == account {
			found = true
			if it.Label == "" {
				t.Fatalf("Item missing label: %+v", it)
			}
		}
	}
	if !found {
		t.Fatalf("List did not contain the stored item: %+v", items)
	}

	if err := Delete(service, account); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := Get(service, account); err == nil {
		t.Fatal("Get succeeded after Delete")
	}
}

func TestKeyringEmptyList(t *testing.T) {
	skipIfSelfProviderLocked(t)
	service := randomName(t)
	items, err := List(service)
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("want empty list, got %+v", items)
	}
}

func TestKeyringValidation(t *testing.T) {
	service := randomName(t)
	account := randomName(t)
	if err := Set("", account, "secret"); err == nil {
		t.Fatal("Set with empty service should fail")
	}
	if err := Set(service, "", "secret"); err == nil {
		t.Fatal("Set with empty account should fail")
	}
	if err := Set(service, account, ""); err == nil {
		t.Fatal("Set with empty secret should fail")
	}
	if _, err := Get("", account); err == nil {
		t.Fatal("Get with empty service should fail")
	}
}

func TestKeyringReplacesExisting(t *testing.T) {
	skipIfSelfProviderLocked(t)
	service := randomName(t)
	account := randomName(t)
	if err := Set(service, account, "old"); err != nil {
		t.Fatalf("Set old failed: %v", err)
	}
	t.Cleanup(func() { _ = Delete(service, account) })
	if err := Set(service, account, "new"); err != nil {
		t.Fatalf("Set new failed: %v", err)
	}
	got, err := Get(service, account)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if got != "new" {
		t.Fatalf("want %q, got %q", "new", got)
	}
	items, err := List(service)
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	count := 0
	for _, it := range items {
		if it.Service == service && it.Account == account {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected one item for service/account, got %d", count)
	}
}

func TestKeyringErrorMessage(t *testing.T) {
	_, err := Get(randomName(t), randomName(t))
	if err == nil {
		t.Fatal("expected error for missing secret")
	}
	if !strings.Contains(err.Error(), "not found") && !strings.Contains(err.Error(), "keyring") {
		t.Fatalf("error should indicate missing secret or keyring, got: %v", err)
	}
}

// TestKeyringForeignItem pins the shared-namespace contract: an item written
// by another tool (no app=oma-ring attribute) is readable, updatable in place
// without duplicating, listed as not-owned, and deletable.
func TestKeyringForeignItem(t *testing.T) {
	skipIfSelfProviderLocked(t)
	svc, collection, err := keyringStore()
	if err != nil {
		t.Fatalf("keyring store: %v", err)
	}
	session, err := svc.OpenSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer svc.Close(session)

	service := randomName(t)
	account := randomName(t)
	attrs := map[string]string{"service": service, "account": account, "writer": "foreign-test"}
	if err := svc.CreateItem(collection, "Foreign: "+service, attrs, ss.NewSecret(session.Path(), "foreign-secret")); err != nil {
		t.Fatalf("CreateItem: %v", err)
	}
	t.Cleanup(func() { _ = Delete(service, account) })

	// Read through the shared namespace.
	got, err := Get(service, account)
	if err != nil {
		t.Fatalf("Get foreign item: %v", err)
	}
	if got != "foreign-secret" {
		t.Fatalf("Get returned %q", got)
	}

	// List surfaces it flagged not-owned, foreign attributes intact.
	items, err := List(service)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	found := false
	for _, it := range items {
		if it.Service == service && it.Account == account {
			found = true
			if it.Owned {
				t.Fatalf("foreign item reported owned: %+v", it)
			}
			if it.Label != "Foreign: "+service {
				t.Fatalf("foreign label not preserved: %q", it.Label)
			}
		}
	}
	if !found {
		t.Fatalf("foreign item missing from List: %+v", items)
	}

	// Set updates it in place — no oma-ring duplicate beside it.
	if err := Set(service, account, "updated"); err != nil {
		t.Fatalf("Set update-in-place: %v", err)
	}
	got, err = Get(service, account)
	if err != nil || got != "updated" {
		t.Fatalf("Get after update: %q, %v", got, err)
	}
	items, err = List(service)
	if err != nil {
		t.Fatalf("List after update: %v", err)
	}
	count := 0
	for _, it := range items {
		if it.Service == service && it.Account == account {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected 1 item after update-in-place, got %d", count)
	}

	// Delete removes it.
	if err := Delete(service, account); err != nil {
		t.Fatalf("Delete foreign item: %v", err)
	}
	if _, err := Get(service, account); err == nil {
		t.Fatal("Get succeeded after Delete on foreign item")
	}
}

// TestKeyringDuplicatePair verifies the namespace contract for colliding
// items: an OmaSeal-owned item and a foreign item can share a
// service/account pair; Get prefers the owned item, Set updates every copy
// so the namespace stays coherent, and Delete removes every copy so the
// credential is actually gone.
func TestKeyringDuplicatePair(t *testing.T) {
	skipIfSelfProviderLocked(t)
	svc, collection, err := keyringStore()
	if err != nil {
		t.Fatalf("keyring store: %v", err)
	}
	session, err := svc.OpenSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer svc.Close(session)

	service := randomName(t)
	account := randomName(t)

	// Foreign copy first, then an OmaSeal copy on the same pair.
	attrs := map[string]string{"service": service, "account": account, "writer": "foreign-test"}
	if err := svc.CreateItem(collection, "Foreign: "+service, attrs, ss.NewSecret(session.Path(), "foreign-secret")); err != nil {
		t.Fatalf("CreateItem foreign: %v", err)
	}
	if err := Set(service, account, "owned-secret"); err != nil {
		t.Fatalf("Set owned: %v", err)
	}
	t.Cleanup(func() { _ = Delete(service, account) })

	// Get prefers the owned copy.
	if got, err := Get(service, account); err != nil || got != "owned-secret" {
		t.Fatalf("Get duplicate pair: %q, %v", got, err)
	}

	// Set updates both copies — a read landing on either returns the new value.
	if err := Set(service, account, "unified"); err != nil {
		t.Fatalf("Set duplicate pair: %v", err)
	}
	if got, err := Get(service, account); err != nil || got != "unified" {
		t.Fatalf("Get after unified Set: %q, %v", got, err)
	}

	// Delete removes every copy — nothing readable survives.
	if err := Delete(service, account); err != nil {
		t.Fatalf("Delete duplicate pair: %v", err)
	}
	if _, err := Get(service, account); err == nil {
		t.Fatal("Get succeeded after Delete on duplicate pair")
	}
}

// A call that overruns its deadline must surface errKeyringTimeout — this is
// the regression guard for the wedged-daemon freeze where bare D-Bus calls
// parked callers (and the agents behind them) indefinitely.
func TestCallWithTimeoutDeadline(t *testing.T) {
	_, err := callWithTimeout("test op", 20*time.Millisecond, func() (int, error) {
		time.Sleep(500 * time.Millisecond)
		return 7, nil
	})
	if !errors.Is(err, errKeyringTimeout) {
		t.Fatalf("expected errKeyringTimeout, got %v", err)
	}
}

func TestCallWithTimeoutFastPath(t *testing.T) {
	v, err := callWithTimeout("test op", time.Second, func() (int, error) {
		return 42, nil
	})
	if err != nil || v != 42 {
		t.Fatalf("fast path: v=%d err=%v", v, err)
	}
}

// Timeout errors must surface with the dedicated code so agents and users
// can tell a wedged daemon apart from a missing secret.
func TestKeyringTimeoutErrorCode(t *testing.T) {
	err := keyringError(fmt.Errorf("%w: connect exceeded 12s", errKeyringTimeout))
	if code := codeFromError(err); code != "keyring_timeout" {
		t.Fatalf("timeout code = %q, want keyring_timeout", code)
	}
}

func TestFatalListMetadataError(t *testing.T) {
	if fatalListMetadataError(nil) {
		t.Fatal("nil must not be fatal")
	}
	for name, err := range map[string]error{
		"timeout":        fmt.Errorf("wrapped: %w", errKeyringTimeout),
		"deadline":       fmt.Errorf("wrapped: %w", context.DeadlineExceeded),
		"closed":         fmt.Errorf("wrapped: %w", dbus.ErrClosed),
		"eof":            fmt.Errorf("wrapped: %w", io.EOF),
		"connection rst": fmt.Errorf("wrapped: %w", syscall.ECONNRESET),
		"broken pipe":    fmt.Errorf("wrapped: %w", syscall.EPIPE),
	} {
		if !fatalListMetadataError(err) {
			t.Errorf("%s should be fatal: %v", name, err)
		}
	}
	for name, err := range map[string]error{
		"vanished item": dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownObject"},
		"bad args":      dbus.Error{Name: "org.freedesktop.DBus.Error.InvalidArgs"},
		"wrapped item":  keyringError(dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownObject"}),
	} {
		if fatalListMetadataError(err) {
			t.Errorf("%s should be skippable: %v", name, err)
		}
	}
}
