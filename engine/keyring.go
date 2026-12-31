package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/zalando/go-keyring"
	ss "github.com/zalando/go-keyring/secret_service"
)

const (
	// appAttribute marks items OmaSeal itself wrote, as provenance. Reads and
	// updates match on service/account alone so items written by other tools
	// (omarchy-secrets-*, keytar, seahorse) share the same namespace.
	// appAttributeVal is intentionally still "oma-ring" so secrets stored before
	// the rename keep consistent metadata; the label (visible in keyring UIs)
	// uses the new name.
	appAttribute    = "app"
	appAttributeVal = "oma-ring"

	secretServiceName   = "org.freedesktop.secrets"
	collectionInterface = "org.freedesktop.Secret.Collection"
	itemInterface       = "org.freedesktop.Secret.Item"
)

// Item is metadata for a stored secret. It intentionally does not include the
// secret value; callers must explicitly request that with GetSecret.
type Item struct {
	Service      string     `json:"service"`
	Account      string     `json:"account"`
	Label        string     `json:"label"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	AccessCount  int        `json:"access_count,omitempty"`
	LastAccessed *time.Time `json:"last_accessed,omitempty"`
	// Owned marks items written by OmaSeal (app=oma-ring). Items sharing the
	// service/account namespace but written by other tools report false so
	// consumers can distinguish provenance before mutating them.
	Owned bool `json:"owned"`
	// Version is the active version number (1 for stores predating
	// versioning and for backends without version support).
	Version int `json:"version,omitempty"`
	// RotationFlagged marks secrets a caller flagged for rotation via
	// `omaseal flag`; RotationReason carries the optional note. Read
	// surfaces alert on these — the value itself is still served.
	RotationFlagged bool   `json:"rotation_flagged,omitempty"`
	RotationReason  string `json:"rotation_reason,omitempty"`
	// Type and Provider carry the labels.json sidecar identity: the item
	// type (e.g. "api-key") and the pinned provider name that steers
	// `omaseal test`. Populated by list enrichment; empty for unlabeled
	// items.
	Type     string `json:"type,omitempty"`
	Provider string `json:"provider,omitempty"`
	// LastTest* carry the cached verdict from tests.json: verdict, reason
	// class, test time, the provider the verdict was issued against, and
	// the provider-reported key expiry when known. Suppressed for
	// ASK-policy items while no agent session is active (KTD4b).
	LastTestVerdict   string     `json:"last_test_verdict,omitempty"`
	LastTestReason    string     `json:"last_test_reason,omitempty"`
	LastTestAt        *time.Time `json:"last_test_at,omitempty"`
	LastTestProvider  string     `json:"last_test_provider,omitempty"`
	LastTestKeyExpiry *time.Time `json:"last_test_key_expiry,omitempty"`
	LastTestExpiresAt *time.Time `json:"last_test_expires_at,omitempty"`
	LastTestStale     bool       `json:"last_test_stale,omitempty"`
}

// keyringError wraps keyring failures with actionable context.
func keyringError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, keyring.ErrNotFound) {
		return newError("not_found", "omaseal set", err)
	}
	if errors.Is(err, errKeyringTimeout) {
		return newError("keyring_timeout", "retry, or restart gnome-keyring — see omaseal doctor", err)
	}
	return newError("keyring_unavailable", "omaseal doctor", fmt.Errorf("keyring: %w", err))
}

// keyringConnectError classifies a failed Secret Service connect: with no
// session bus reachable from this shell the keyring may be fine in the
// desktop session, so report session_unreachable rather than a broken
// keyring.
func keyringConnectError(err error) error {
	if busUnreachable() && !errors.Is(err, errKeyringTimeout) {
		return newSessionUnreachable(fmt.Errorf("%w: %v", errBusUnreachable, err))
	}
	return keyringError(err)
}

// errKeyringTimeout marks operations that exceeded their deadline against the
// Secret Service daemon. Callers can errors.Is it to distinguish a wedged
// daemon from a real failure — a wedged daemon must fail fast instead of
// parking the caller (and any agent tool call behind it) forever.
var errKeyringTimeout = errors.New("keyring operation timed out")

// Calls that never surface a user prompt get a short deadline: connect,
// search, session open, and property reads are pure daemon round-trips.
const keyringOpTimeout = 12 * time.Second

// Calls that can surface a gcr unlock/create prompt get a human-scale
// deadline so a legitimate prompt still completes — but an orphaned prompt
// (daemon restart, stale bus-name owner) cannot wedge the process for hours.
const keyringPromptTimeout = 2 * time.Minute

// callWithTimeout runs fn in a goroutine and abandons it after d. The
// zalando secret_service methods take no context, so a goroutine+select is
// the only way to bound them; the abandoned call's reply is harmless — godbus
// drops it once nobody reads the result channel.
func callWithTimeout[T any](op string, d time.Duration, fn func() (T, error)) (T, error) {
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	go func() {
		v, err := fn()
		done <- result{v, err}
	}()
	select {
	case r := <-done:
		return r.v, r.err
	case <-time.After(d):
		var zero T
		return zero, fmt.Errorf("%w: %s exceeded %s", errKeyringTimeout, op, d)
	}
}

func runWithTimeout(op string, d time.Duration, fn func() error) error {
	_, err := callWithTimeout(op, d, func() (struct{}, error) {
		return struct{}{}, fn()
	})
	return err
}

// keyringStore returns a connected SecretService and the default collection.
func keyringStore() (*ss.SecretService, dbus.BusObject, error) {
	svc, err := callWithTimeout("connect", keyringOpTimeout, func() (*ss.SecretService, error) {
		return ss.NewSecretService()
	})
	if err != nil {
		return nil, nil, keyringConnectError(err)
	}
	collection := svc.GetLoginCollection()
	if err := runWithTimeout("unlock collection", keyringPromptTimeout, func() error {
		return svc.Unlock(collection.Path())
	}); err != nil {
		return nil, nil, keyringError(err)
	}
	return svc, collection, nil
}

// unlockDesktopKeyring uses a private bus: abandoning go-keyring's shared
// Unlock call would leave its prompt running after the request was revoked.
func unlockDesktopKeyring(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Keep the transport alive just long enough to send Dismiss on cancellation.
	// Cancelling its own context also interrupts a stalled Auth or Hello.
	lifetime, closeBus := context.WithCancel(context.WithoutCancel(ctx))
	defer closeBus()
	connect, stop := context.WithTimeout(ctx, keyringOpTimeout)
	defer stop()
	type connection struct {
		bus *dbus.Conn
		err error
	}
	ready := make(chan connection, 1)
	go func() {
		bus, err := dbus.ConnectSessionBus(dbus.WithContext(lifetime))
		ready <- connection{bus, err}
	}()
	select {
	case <-connect.Done():
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return keyringConnectError(errKeyringTimeout)
	case result := <-ready:
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if result.err != nil {
			return keyringConnectError(result.err)
		}
		ctx, cancel := context.WithTimeout(ctx, keyringPromptTimeout)
		defer cancel()
		err := unlockDesktopCollection(ctx, result.bus)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return keyringError(err)
	}
}

func unlockDesktopCollection(ctx context.Context, bus *dbus.Conn) error {
	const (
		service = "org.freedesktop.Secret.Service"
		login   = dbus.ObjectPath("/org/freedesktop/secrets/collection/login")
		alias   = dbus.ObjectPath("/org/freedesktop/secrets/aliases/default")
	)
	obj := bus.Object(secretServiceName, svcBasePath)
	// Match go-keyring's GetLoginCollection preference without an unbounded
	// GetProperty call. Providers without a login collection use the alias.
	collection := alias
	var collections dbus.Variant
	if err := obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, service, "Collections").Store(&collections); err == nil {
		paths, _ := collections.Value().([]dbus.ObjectPath)
		if slices.Contains(paths, login) {
			collection = login
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var unlocked []dbus.ObjectPath
	var prompt dbus.ObjectPath
	if err := obj.CallWithContext(ctx, service+".Unlock", 0, []dbus.ObjectPath{collection}).Store(&unlocked, &prompt); err != nil {
		return err
	}
	if prompt != "/" {
		paths, err := waitDesktopKeyringPrompt(ctx, bus, prompt)
		if err != nil {
			return err
		}
		unlocked = append(unlocked, paths...)
	}
	if len(unlocked) != 1 || collection != alias && unlocked[0] != collection {
		return errors.New("keyring collection was not unlocked")
	}
	return nil
}

func waitDesktopKeyringPrompt(ctx context.Context, bus *dbus.Conn, path dbus.ObjectPath) ([]dbus.ObjectPath, error) {
	const prompt = "org.freedesktop.Secret.Prompt"
	var owner string
	if err := bus.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, secretServiceName).Store(&owner); err != nil {
		return nil, err
	}
	if err := bus.AddMatchSignalContext(ctx, dbus.WithMatchSender(owner), dbus.WithMatchObjectPath(path), dbus.WithMatchInterface(prompt), dbus.WithMatchMember("Completed")); err != nil {
		return nil, err
	}
	signals := make(chan *dbus.Signal, 1)
	bus.Signal(signals)
	obj := bus.Object(owner, path)
	defer func() {
		if ctx.Err() != nil {
			// The parent is already canceled. Never wait for a daemon reply.
			obj.Call(prompt+".Dismiss", dbus.FlagNoReplyExpected)
		}
	}()
	if err := obj.CallWithContext(ctx, prompt+".Prompt", 0, "").Err; err != nil {
		return nil, err
	}
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case signal, ok := <-signals:
			if !ok {
				return nil, dbus.ErrClosed
			}
			if signal.Sender != owner || signal.Path != path || signal.Name != prompt+".Completed" {
				continue
			}
			var dismissed bool
			var result dbus.Variant
			if err := dbus.Store(signal.Body, &dismissed, &result); err != nil {
				return nil, err
			}
			if dismissed {
				return nil, errPromptCancelled
			}
			paths, _ := result.Value().([]dbus.ObjectPath)
			return paths, nil
		}
	}
}

// findItems returns every item matching service and account, regardless of
// which tool wrote it. Several physical items can share the pair (different
// writers stamped the same attributes).
func findItems(svc *ss.SecretService, collection dbus.BusObject, service, account string) ([]dbus.ObjectPath, error) {
	search := map[string]string{
		"service": service,
		"account": account,
	}
	paths, err := callWithTimeout("search items", keyringOpTimeout, func() ([]dbus.ObjectPath, error) {
		return svc.SearchItems(collection, search)
	})
	if err != nil {
		return nil, keyringError(err)
	}
	if len(paths) == 0 {
		return nil, keyringError(keyring.ErrNotFound)
	}
	return paths, nil
}

// findItem returns the single item matching service and account for reads.
// When several items collide on those attributes, the OmaSeal-owned one wins
// so reads prefer the item this tool manages.
func findItem(svc *ss.SecretService, collection dbus.BusObject, service, account string) (dbus.ObjectPath, error) {
	paths, err := findItems(svc, collection, service, account)
	if err != nil {
		return "", err
	}
	if len(paths) == 1 {
		return paths[0], nil
	}
	for _, p := range paths {
		if attrs, err := itemAttributes(svc, p); err == nil && attrs[appAttribute] == appAttributeVal {
			return p, nil
		}
	}
	return paths[0], nil
}

// Set stores a secret under service and account.
func (ssStore) Set(service, account, secret string) error {
	if service == "" || account == "" || secret == "" {
		return errors.New("service, account, and secret must not be empty")
	}

	svc, collection, err := keyringStore()
	if err != nil {
		return err
	}

	session, err := callWithTimeout("open session", keyringOpTimeout, func() (dbus.BusObject, error) {
		return svc.OpenSession()
	})
	if err != nil {
		return keyringError(err)
	}
	defer runWithTimeout("close session", keyringOpTimeout, func() error {
		return svc.Close(session)
	})

	// Existing items addressed by service/account are updated in place,
	// preserving whatever attributes they carry — including foreign ones, so
	// updating an omarchy-secrets or keytar item never creates a duplicate
	// beside it. When several items collide on the pair, all copies are
	// updated so any subsequent read returns the new value regardless of
	// which physical item it lands on.
	if paths, err := findItems(svc, collection, service, account); err == nil {
		var setErr error
		for _, p := range paths {
			obj := svc.Object(secretServiceName, p)
			if callErr := runWithTimeout("set secret", keyringPromptTimeout, func() error {
				return obj.Call(itemInterface+".SetSecret", 0, ss.NewSecret(session.Path(), secret)).Err
			}); callErr != nil {
				setErr = callErr
			}
		}
		return keyringError(setErr)
	} else if !errors.Is(err, keyring.ErrNotFound) {
		return err
	}

	attributes := map[string]string{
		appAttribute: appAttributeVal,
		"service":    service,
		"account":    account,
	}
	label := fmt.Sprintf("OmaSeal: %s / %s", service, account)

	if err := runWithTimeout("create item", keyringPromptTimeout, func() error {
		return svc.CreateItem(collection, label, attributes, ss.NewSecret(session.Path(), secret))
	}); err != nil {
		return keyringError(err)
	}
	return nil
}

// Get retrieves the secret for service and account.
func (ssStore) Get(service, account string) (string, error) {
	if service == "" || account == "" {
		return "", errors.New("service and account must not be empty")
	}

	svc, collection, err := keyringStore()
	if err != nil {
		return "", err
	}

	p, err := findItem(svc, collection, service, account)
	if err != nil {
		return "", err
	}

	session, err := callWithTimeout("open session", keyringOpTimeout, func() (dbus.BusObject, error) {
		return svc.OpenSession()
	})
	if err != nil {
		return "", keyringError(err)
	}
	defer runWithTimeout("close session", keyringOpTimeout, func() error {
		return svc.Close(session)
	})

	if err := runWithTimeout("unlock item", keyringPromptTimeout, func() error {
		return svc.Unlock(p)
	}); err != nil {
		return "", keyringError(err)
	}

	secret, err := callWithTimeout("get secret", keyringPromptTimeout, func() (*ss.Secret, error) {
		return svc.GetSecret(p, session.Path())
	})
	if err != nil {
		return "", keyringError(err)
	}
	return string(secret.Value), nil
}

// Delete removes the secret for service and account.
func (ssStore) Delete(service, account string) error {
	if service == "" || account == "" {
		return errors.New("service and account must not be empty")
	}

	svc, collection, err := keyringStore()
	if err != nil {
		return err
	}

	// Every item matching the pair is deleted — a credential is addressed by
	// service/account, so removing only one of several colliding copies would
	// leave the "deleted" secret readable through the survivor.
	paths, err := findItems(svc, collection, service, account)
	if err != nil {
		return err
	}
	var delErr error
	for _, p := range paths {
		if err := runWithTimeout("delete item", keyringPromptTimeout, func() error {
			return svc.Delete(p)
		}); err != nil {
			delErr = err
		}
	}
	return keyringError(delErr)
}

// List returns metadata for every item in the collection addressed by
// service/account attributes, regardless of which tool wrote it. Items lacking
// either attribute are skipped — nothing in the CLI can address them. If
// service is non-empty, only items for that service are returned.
func (ssStore) List(service string) ([]Item, error) {
	svc, collection, err := keyringStore()
	if err != nil {
		return nil, err
	}

	var paths []dbus.ObjectPath
	if service != "" {
		// Server-side search keeps filtered lists cheap — one round-trip
		// instead of a metadata fetch per collection item.
		paths, err = callWithTimeout("search items", keyringOpTimeout, func() ([]dbus.ObjectPath, error) {
			return svc.SearchItems(collection, map[string]string{"service": service})
		})
		if err != nil {
			return nil, keyringError(err)
		}
	} else {
		// Secret Service search requires at least one attribute, so enumerate
		// the collection's Items property and filter client-side.
		v, err := callWithTimeout("list items", keyringOpTimeout, func() (dbus.Variant, error) {
			return collection.GetProperty(collectionInterface + ".Items")
		})
		if err != nil {
			return nil, keyringError(err)
		}
		var ok bool
		paths, ok = v.Value().([]dbus.ObjectPath)
		if !ok {
			return nil, keyringError(fmt.Errorf("unexpected type for %s.Items: %T", collectionInterface, v.Value()))
		}
	}

	// Per-item metadata fetches dominate list latency on large collections
	// (one D-Bus round-trip each, serialized). Fetch them concurrently.
	items := make([]Item, 0, len(paths))
	var mu sync.Mutex
	var wg sync.WaitGroup
	var failures int
	var fatalErr error
	sem := make(chan struct{}, 64)
	for _, p := range paths {
		wg.Add(1)
		go func(path dbus.ObjectPath) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			item, err := readItemMetadata(svc, path)
			if err != nil {
				mu.Lock()
				failures++
				if fatalErr == nil && fatalListMetadataError(err) {
					fatalErr = err
				}
				mu.Unlock()
				return // locked, vanished, or foreign item; skip it
			}
			if item.Service == "" || item.Account == "" {
				return
			}
			mu.Lock()
			items = append(items, item)
			mu.Unlock()
		}(p)
	}
	wg.Wait()

	// A vanished or malformed foreign item is normal collection churn. Only a
	// dead/timed-out daemon makes the result untrustworthy — otherwise report
	// the good items and skip the rest instead of failing the whole listing.
	if fatalErr != nil {
		if errors.Is(fatalErr, context.DeadlineExceeded) && !errors.Is(fatalErr, errKeyringTimeout) {
			fatalErr = fmt.Errorf("%w: item metadata: %v", errKeyringTimeout, fatalErr)
		}
		return nil, keyringError(fmt.Errorf("item metadata: %w", fatalErr))
	}
	if failures > 0 {
		WriteLog("list: %d of %d items skipped (metadata read failed)", failures, len(paths))
	}

	// Concurrent fetch scrambles collection order; restore a stable one.
	sort.Slice(items, func(i, j int) bool {
		return statKeyLess(items[i], items[j])
	})
	return items, nil
}

// itemAttrTimeout bounds every per-item D-Bus call so a hung daemon stalls a
// single list for seconds, not forever — wg.Wait() would otherwise never
// return, wedging the panel refresh and the sequential MCP server loop.
const itemAttrTimeout = 10 * time.Second

// fatalListMetadataError distinguishes daemon-level failures (the listing is
// incomplete and unsafe to trust) from per-item churn such as a foreign key
// disappearing between enumerating paths and reading properties.
func fatalListMetadataError(err error) bool {
	return errors.Is(err, errKeyringTimeout) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, dbus.ErrClosed) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE)
}

// itemAttributes fetches just the Attributes property of an item.
func itemAttributes(svc *ss.SecretService, path dbus.ObjectPath) (map[string]string, error) {
	obj := svc.Object(secretServiceName, path)
	ctx, cancel := context.WithTimeout(context.Background(), itemAttrTimeout)
	defer cancel()
	var v dbus.Variant
	if err := obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, itemInterface, "Attributes").Store(&v); err != nil {
		return nil, err
	}
	attrs, _ := v.Value().(map[string]string)
	return attrs, nil
}

// readItemMetadata pulls all Item interface properties in one GetAll call —
// four round-trips per item would otherwise make large keyrings unusably slow.
func readItemMetadata(svc *ss.SecretService, path dbus.ObjectPath) (Item, error) {
	obj := svc.Object(secretServiceName, path)

	ctx, cancel := context.WithTimeout(context.Background(), itemAttrTimeout)
	defer cancel()
	var props map[string]dbus.Variant
	if err := obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.GetAll", 0, itemInterface).Store(&props); err != nil {
		return Item{}, keyringError(err)
	}

	attrs, _ := props["Attributes"].Value().(map[string]string)
	label, _ := props["Label"].Value().(string)

	var created, updated time.Time
	if c, ok := props["Created"].Value().(uint64); ok {
		created = time.Unix(int64(c), 0).UTC()
	}
	if m, ok := props["Modified"].Value().(uint64); ok {
		updated = time.Unix(int64(m), 0).UTC()
	}

	return Item{
		Service:   attrs["service"],
		Account:   attrs["account"],
		Label:     label,
		CreatedAt: created,
		UpdatedAt: updated,
		Owned:     attrs[appAttribute] == appAttributeVal,
		Version:   1, // backends without version support report v1
	}, nil
}
