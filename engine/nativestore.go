package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"filippo.io/age"
	"github.com/zalando/go-keyring"
	"golang.org/x/term"
)

// nativeStore is the age-encrypted file backend (backend: native). Design
// and proven invariants: docs/design/native-store.md.
//
// Layout under $XDG_STATE_HOME/omaseal/native/:
//
//	identity.age  — X25519 private key, scrypt-passphrase-wrapped
//	                (or the login Keychain, when backend is keychain)
//	identity.pub  — cleartext public recipient (not secret)
//	store.json    — format 2: {"format":2,"items":[{"key":"svc/acct",...}]}
//	                format 1 (still readable): {"items":{"svc/acct":{ct,...}}}
//	store.lock    — flock target serializing writers
//
// Session identity (tmpfs, agentRuntimeDir()):
//
//	native-session.age  — identity re-wrapped to an ephemeral session key
//	native-session.json — {"key": "AGE-SECRET-…", "expires": unix} 0600
//
// The asymmetric property: Set/Delete/List encrypt to the public recipient
// (and any committed additional machine recipients — nativerecipients.go)
// and never consult key material, so they work while locked and a failed
// unlock is a failed read — never a write (the Sept-30 re-key class,
// eliminated by construction).
type nativeStore struct {
	dir         string                             // state dir for the store files
	runtimeDir  string                             // tmpfs dir for session identity
	pub         *age.X25519Recipient               // always available — public half
	identity    atomic.Pointer[age.X25519Identity] // nil while locked
	identityEnc []byte                             // passphrase-wrapped identity blob
	prompt      func(label string) (string, error) // nil → never prompt
	now         func() time.Time
	// sessionIdent is the identity pointer that came from (or was written to)
	// the tmpfs session. A held identity equal to it is session-backed and is
	// dropped when the session files vanish or expire; any other held identity
	// (the provider daemon's prompt-derived unlock) is governed by its own
	// marker/TTL and never touched here.
	sessionIdent atomic.Pointer[age.X25519Identity]
	replica      bool             // read-only synced copy — Set/Delete/rotate refuse
	extra        []namedRecipient // committed additional recipients; Set encrypts to these
	ids          identityHolder   // at-rest wrapped identity; file or Keychain
}

var _ Store = (*nativeStore)(nil)

// nativeDoc is the in-memory store. On disk it is encoded as format 2
// (an items array) so a pre-versioning binary fails closed — see
// parseNativeDoc. Format 1 ({"items":{...map...}}) is still readable.
type nativeDoc struct {
	Items map[string]nativeItem `json:"items"`
}

// nativeStoreFormat is the store.json format this binary writes. A top-level
// "format" field alone is not enough to protect history: a pre-change
// decoder ignores unknown fields, rewrites the whole document, and drops
// Versions and Tomb — which can revive a tombstoned item (its CT remains).
// Format 2 stores items as an array, which encoding/json cannot unmarshal
// into the old map[string]nativeItem field; the old read() then errors and
// updateErr returns without writing.
const nativeStoreFormat = 2

// nativeVersion is one historical version of an item. Version numbers are
// append-only and never reused — even across a tombstone, since the
// tombstoned item retains its Versions. CT is the age-encrypted envelope,
// same as the item's active blob.
type nativeVersion struct {
	V       int    `json:"v"`
	CT      string `json:"ct"`
	Created int64  `json:"created"`
}

type nativeItem struct {
	// CT is the ACTIVE ciphertext — kept as the live read path so every
	// existing consumer is unaffected. Versions records the full history.
	CT      string `json:"ct"`
	Created int64  `json:"created"`
	Updated int64  `json:"updated"`
	// External marks provenance: true means the item originated outside
	// OmaSeal (carried over a migration); false/zero means OmaSeal wrote it.
	// Inverted on purpose: records predating this field unmarshal as
	// External=false → Owned=true, the correct default while only omaseal
	// writes the native store.
	External bool `json:"external,omitempty"`
	// Versions is the append-only history; an item predating versioning
	// (no Versions) reads as v1 and seeds v1 on its next write.
	Versions []nativeVersion `json:"versions,omitempty"`
	// Tomb marks a deleted item: Get returns not_found, List omits, but
	// history is retained so version numbers are never reused and the
	// delete is itself a versioned event. rm --purge clears ciphertext
	// and records the last number in LastV so a later Set continues
	// from LastV+1.
	Tomb  bool `json:"tomb,omitempty"`
	LastV int  `json:"last_v,omitempty"`
}

// nativeEnvelope binds the plaintext to its name — a ciphertext moved under
// a different service/account fails the check after decrypt (ErrTamper).
type nativeEnvelope struct {
	Svc   string `json:"s"`
	Acct  string `json:"a"`
	Value string `json:"v"`
}

// nativeSession is the runtime-dir sidecar for the session-wrapped identity.
type nativeSession struct {
	Key     string `json:"key"`
	Expires int64  `json:"expires"`
}

var (
	errNativeLocked = errors.New("store locked")
	errNativeTamper = errors.New("value not bound to this name")
	errItemExists   = errors.New("item already present")
)

// nativeKey is the store.json key for a credential. Each half is percent-
// escaped (%25 → %, %2F → /) so a '/' or '%' in a foreign SS attribute can
// neither collide with the separator nor forge another item's key — URL-keyed
// services (https://…) are a real credential-manager convention. Paired with
// the strings.Cut + unescKeyPart split in List.
func nativeKey(service, account string) string {
	return escKeyPart(service) + "/" + escKeyPart(account)
}

func escKeyPart(s string) string {
	s = strings.ReplaceAll(s, "%", "%25")
	return strings.ReplaceAll(s, "/", "%2F")
}

// unescKeyPart reverses escKeyPart; unknown %-sequences pass through
// untouched so keys written before escaping shipped (plain svc/acct) still
// read correctly.
func unescKeyPart(s string) string {
	s = strings.ReplaceAll(s, "%2F", "/")
	return strings.ReplaceAll(s, "%25", "%")
}

const (
	nativeIdentityFile = "identity.age"
	nativePubFile      = "identity.pub"
	nativeStoreFile    = "store.json"
	nativeLockFile     = "store.lock"
	nativeSessAgeFile  = "native-session.age"
	nativeSessJSONFile = "native-session.json"
	defaultNativeTTL   = 15 * time.Minute
)

// newNativeStore returns the production native backend rooted at
// $XDG_STATE_HOME/omaseal/native with the agent runtime dir for sessions.
func newNativeStore() *nativeStore {
	base := svcXDGDir("XDG_STATE_HOME", ".local", "state")
	s := newNativeStoreAt(filepath.Join(base, "omaseal", "native"), agentRuntimeDir())
	cfg, err := loadConfig()
	if err == nil {
		s.replica = cfg.Replica
	}
	if replicaFromEnv() {
		s.replica = true
	}
	// Keychain holds the identity only when explicitly opted in and
	// this is not a replica — replica always uses identity.age (R3).
	if !s.replica && err == nil && cfg.Backend == "keychain" && keychainBackendSupported() {
		s.ids = newKeychainHolder(systemKeyring(), s.dir)
	}
	return s
}

// newNativeStoreAt is the testable constructor — dirs and prompt injected.
func newNativeStoreAt(dir, runtimeDir string) *nativeStore {
	return &nativeStore{
		dir:        dir,
		runtimeDir: runtimeDir,
		prompt:     nativePassphrasePromptTTY,
		now:        func() time.Time { return time.Now().UTC() },
		ids:        fileIdentityHolder{dir: dir},
	}
}

// --- Store interface -----------------------------------------------------

// Set encrypts value to the public recipient — works while locked.
func (s *nativeStore) Set(service, account, secret string) error {
	return s.set(service, account, secret, true, false)
}

// migrateSet is Set with carried provenance — used by `omaseal migrate` so an
// item written by another tool keeps its external flag in the native store.
// Set-if-absent under the flock: a concurrent Set landing between the
// migrate presence check and this write must not be overwritten (errItemExists).
func (s *nativeStore) migrateSet(service, account, secret string, owned bool) error {
	return s.set(service, account, secret, owned, true)
}

func (s *nativeStore) set(service, account, secret string, owned, ifAbsent bool) error {
	if service == "" || account == "" || secret == "" {
		return errors.New("service, account, and secret must not be empty")
	}
	if err := s.ensureInit(); err != nil {
		return err
	}
	if err := s.refuseReplicaWrite(); err != nil {
		return err
	}
	key := nativeKey(service, account)
	var existed bool
	err := s.updateErr(func(d *nativeDoc) error {
		if _, ok := d.Items[key]; ok && ifAbsent {
			existed = true
			return nil
		}
		// Reload the committed recipient set inside the lock so a
		// concurrent rotation is not missed (Set would otherwise
		// encrypt to a stale set and overwrite a just-rotated item).
		if err := s.loadExtra(); err != nil {
			return err
		}
		ct, err := s.encryptEnvelope(nativeEnvelope{Svc: service, Acct: account, Value: secret})
		if err != nil {
			return err
		}
		it, ok := d.Items[key]
		if !ok {
			it.Created = s.now().Unix()
		}
		// Version history: a legacy item (no Versions) seeds v1 from its
		// current blob so the prior value is preserved; then append vN+1.
		// Numbers are minted from the last version — never reused, even
		// across a tombstone or a purge (LastV holds the number after
		// ciphertext is destroyed).
		if it.CT != "" && len(it.Versions) == 0 {
			it.Versions = []nativeVersion{{V: 1, CT: it.CT, Created: it.Updated}}
		}
		v := 1
		switch {
		case len(it.Versions) > 0:
			v = it.Versions[len(it.Versions)-1].V + 1
		case it.LastV > 0:
			v = it.LastV + 1
		}
		it.Versions = append(it.Versions, nativeVersion{V: v, CT: ct, Created: s.now().Unix()})
		it.CT = ct
		it.Tomb = false // a set resurrects a tombstoned item, history intact
		it.LastV = 0    // Versions now carries the number
		it.Updated = s.now().Unix()
		it.External = !owned
		d.Items[key] = it
		return nil
	})
	if existed {
		return errItemExists
	}
	return err
}

// Get decrypts the value bound to service/account — needs the identity.
func (s *nativeStore) Get(service, account string) (string, error) {
	if service == "" || account == "" {
		return "", errors.New("service and account must not be empty")
	}
	if err := s.ensureInit(); err != nil {
		return "", err
	}
	d, err := s.read()
	if err != nil {
		return "", err
	}
	it, ok := d.Items[nativeKey(service, account)]
	if !ok || it.Tomb {
		return "", newError("not_found", "omaseal set", keyring.ErrNotFound)
	}
	if err := s.ensureIdentity(); err != nil {
		return "", err
	}
	return s.decryptEnvelope(service, account, it)
}

// Delete removes the item under the write lock — works while locked.
func (s *nativeStore) Delete(service, account string) error {
	if service == "" || account == "" {
		return errors.New("service and account must not be empty")
	}
	if err := s.ensureInit(); err != nil {
		return err
	}
	if err := s.refuseReplicaWrite(); err != nil {
		return err
	}
	key := nativeKey(service, account)
	var found bool
	err := s.update(func(d *nativeDoc) {
		it, ok := d.Items[key]
		if ok && !it.Tomb {
			found = true
			it.Tomb = true
			it.Updated = s.now().Unix()
			d.Items[key] = it
		}
	})
	if err != nil {
		return err
	}
	if !found {
		return newError("not_found", "omaseal list", keyring.ErrNotFound)
	}
	return nil
}

// Purge destroys every ciphertext for an item (active CT and all
// Versions) and keeps only the last version number so a later Set
// continues from LastV+1 and never reuses a number. The item stays
// tombstoned. This is the destructive path; Delete only hides.
func (s *nativeStore) Purge(service, account string) error {
	if service == "" || account == "" {
		return errors.New("service and account must not be empty")
	}
	if err := s.ensureInit(); err != nil {
		return err
	}
	if err := s.refuseReplicaWrite(); err != nil {
		return err
	}
	key := nativeKey(service, account)
	var found bool
	err := s.update(func(d *nativeDoc) {
		it, ok := d.Items[key]
		if !ok || !itemHasCiphertext(it) {
			return
		}
		found = true
		last := itemVersion(it)
		it.CT = ""
		it.Versions = nil
		it.LastV = last
		it.Tomb = true
		it.Updated = s.now().Unix()
		d.Items[key] = it
	})
	if err != nil {
		return err
	}
	if !found {
		return newError("not_found", "omaseal list", keyring.ErrNotFound)
	}
	return nil
}

// List returns cleartext names + timestamps — names are the exposure either
// way (store.json is on disk), so no unlock is required; matches the design
// doc and keeps the panel cheap.
func (s *nativeStore) List(service string) ([]Item, error) {
	if err := s.ensureInit(); err != nil {
		return nil, err
	}
	return s.listMetadata(service)
}

// A full-screen reader owns the terminal and must not start first-use setup.
func (s *nativeStore) listMetadata(service string) ([]Item, error) {
	d, err := s.read()
	if err != nil {
		return nil, err
	}
	items := make([]Item, 0, len(d.Items))
	for k, it := range d.Items {
		if it.Tomb {
			continue
		}
		rawSvc, rawAcct, ok := strings.Cut(k, "/")
		if !ok || rawSvc == "" || rawAcct == "" {
			continue
		}
		svc, acct := unescKeyPart(rawSvc), unescKeyPart(rawAcct)
		if service != "" && svc != service {
			continue
		}
		items = append(items, Item{
			Service:   svc,
			Account:   acct,
			Label:     fmt.Sprintf("OmaSeal: %s / %s", svc, acct),
			CreatedAt: time.Unix(it.Created, 0).UTC(),
			UpdatedAt: time.Unix(it.Updated, 0).UTC(),
			Owned:     !it.External,
			Version:   itemVersion(it),
		})
	}
	return items, nil
}

// itemVersion is the active version number — an unversioned legacy item
// reads as v1.
func itemVersion(it nativeItem) int {
	if len(it.Versions) > 0 {
		return it.Versions[len(it.Versions)-1].V
	}
	if it.LastV > 0 {
		return it.LastV
	}
	return 1
}

func itemHasCiphertext(it nativeItem) bool {
	if it.CT != "" {
		return true
	}
	for _, v := range it.Versions {
		if v.CT != "" {
			return true
		}
	}
	return false
}

// nativeVersionInfo is one entry in `omaseal history` — metadata only,
// never the value.
type nativeVersionInfo struct {
	V       int
	Created int64
	Active  bool
}

// Versions lists an item's history newest-first — names and timestamps
// only, so no unlock is required (same exposure class as List).
func (s *nativeStore) Versions(service, account string) ([]nativeVersionInfo, bool, error) {
	if err := s.ensureInit(); err != nil {
		return nil, false, err
	}
	d, err := s.read()
	if err != nil {
		return nil, false, err
	}
	it, ok := d.Items[nativeKey(service, account)]
	if !ok {
		return nil, false, newError("not_found", "omaseal list", keyring.ErrNotFound)
	}
	vers := it.Versions
	if len(vers) == 0 && it.CT != "" {
		vers = []nativeVersion{{V: 1, Created: it.Updated}}
	}
	out := make([]nativeVersionInfo, 0, len(vers))
	for i := len(vers) - 1; i >= 0; i-- {
		out = append(out, nativeVersionInfo{
			V:       vers[i].V,
			Created: vers[i].Created,
			Active:  !it.Tomb && i == len(vers)-1,
		})
	}
	return out, it.Tomb, nil
}

// GetVersion decrypts a specific version — same identity/tamper path as Get.
func (s *nativeStore) GetVersion(service, account string, v int) (string, error) {
	if err := s.ensureInit(); err != nil {
		return "", err
	}
	d, err := s.read()
	if err != nil {
		return "", err
	}
	it, ok := d.Items[nativeKey(service, account)]
	if !ok {
		return "", newError("not_found", "omaseal list", keyring.ErrNotFound)
	}
	var ct string
	for _, ver := range it.Versions {
		if ver.V == v {
			ct = ver.CT
			break
		}
	}
	if ct == "" {
		if v == 1 && len(it.Versions) == 0 && it.CT != "" {
			ct = it.CT // legacy v1
		} else {
			return "", newError("not_found", fmt.Sprintf("no version %d", v), keyring.ErrNotFound)
		}
	}
	if err := s.ensureIdentity(); err != nil {
		return "", err
	}
	return s.decryptEnvelope(service, account, nativeItem{CT: ct})
}

// --- Unlock / session identity ---------------------------------------------

// unlockIdentity verifies a passphrase against identity.age and, on success,
// holds the identity in memory and seeds the tmpfs session files expiring at
// expires. A wrong passphrase is a failed read — nothing on disk is touched
// (invariant I2).
func (s *nativeStore) unlockIdentity(passphrase string, expires time.Time) error {
	if err := s.unwrapIdentity(passphrase); err != nil {
		return err
	}
	return s.seedSession(expires)
}

// sessionLive reports whether the tmpfs session file exists and is
// unexpired. It reads only the non-secret JSON header's expiry; key material
// stays untouched.
func (s *nativeStore) sessionLive() bool {
	sess, err := s.readSessionHeader()
	return err == nil && s.now().Unix() <= sess.Expires
}

// readSessionHeader reads the non-secret JSON half of the tmpfs session.
func (s *nativeStore) readSessionHeader() (nativeSession, error) {
	var sess nativeSession
	raw, err := os.ReadFile(filepath.Join(s.runtimeDir, nativeSessJSONFile))
	if err != nil {
		return sess, err
	}
	err = json.Unmarshal(raw, &sess)
	return sess, err
}

// unwrapIdentity verifies the passphrase and holds the identity in memory
// only, without seeding the tmpfs session; unlockIdentity adds the seed.
func (s *nativeStore) unwrapIdentity(passphrase string) error {
	id, err := s.unwrapIdentityPass(passphrase)
	if err != nil {
		return err
	}
	s.identity.Store(id)
	return nil
}

// unwrapIdentityPass is unwrapIdentity minus the memory commit — callers
// that must gate publication (the provider's prompt path) store the identity
// themselves only after their veto checks pass.
func (s *nativeStore) unwrapIdentityPass(passphrase string) (*age.X25519Identity, error) {
	if s.identityEnc == nil {
		blob, err := s.readIdentity()
		if errors.Is(err, os.ErrNotExist) {
			return nil, newError("store_uninitialized", "omaseal get (or migrate) in a terminal first", err)
		}
		if err != nil {
			return nil, keyringError(err)
		}
		s.identityEnc = blob
	}
	sid, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return nil, keyringError(err)
	}
	src, err := age.Decrypt(bytes.NewReader(s.identityEnc), sid)
	if err != nil {
		return nil, newError("unlock_denied", "wrong passphrase", fmt.Errorf("unlock: %w", err))
	}
	raw, err := io.ReadAll(src)
	if err != nil {
		return nil, keyringError(err)
	}
	id, err := age.ParseX25519Identity(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, keyringError(err)
	}
	return id, nil
}

// ensureIdentity resolves the decryption identity: memory → tmpfs session →
// TTY prompt → locked error. Never prompts for agents/non-TTY callers.
func (s *nativeStore) ensureIdentity() error {
	if cur := s.identity.Load(); cur != nil {
		// A long-lived process (MCP server, daemon) must not outlive a lock
		// done elsewhere: a session-backed identity is only valid while its
		// session files are. Checked per access.
		if cur != s.sessionIdent.Load() || s.sessionLive() {
			return nil
		}
		s.identity.CompareAndSwap(cur, nil)
		s.sessionIdent.Store(nil)
	}
	if err := s.loadSession(); err == nil {
		return nil
	}
	// Only a caller that can actually prompt joins the unlock gate; agents,
	// the MCP server and the daemon's store (no TTY) fail fast as before.
	if s.prompt != nil && stdinIsTTY() {
		declined := false
		gerr := withUnlockGate(context.Background(), cliGateNotice,
			func() bool { return s.loadSession() == nil },
			func() error {
				pass, err := s.prompt("OmaSeal passphrase")
				if codeFromError(err) == "unlock_timeout" {
					if s.loadSession() == nil {
						return nil // unlocked out of band while the prompt sat open
					}
					return err // say why, rather than a bare locked
				}
				if err != nil || pass == "" {
					declined = true
					return nil
				}
				// One computed expiry for both the native and agent windows.
				exp := unlockExpiryAt(s.now())
				if uerr := s.unlockIdentity(pass, exp); uerr != nil {
					return uerr
				}
				mintAgentSessionIfAsk(exp)
				return nil
			})
		if gerr != nil {
			return gerr
		}
		if !declined {
			return nil
		}
	}
	return lockedOrUnreachable()
}

// seedSession re-wraps the in-memory identity to an ephemeral key in the
// runtime dir — tmpfs, 0600, dies at logout like the agent session file.
func (s *nativeStore) seedSession(expires time.Time) error {
	if s.identity.Load() == nil {
		return errNativeLocked
	}
	eph, err := age.GenerateX25519Identity()
	if err != nil {
		return keyringError(err)
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, eph.Recipient())
	if err != nil {
		return keyringError(err)
	}
	if _, err := w.Write([]byte(s.identity.Load().String())); err != nil {
		return keyringError(err)
	}
	if err := w.Close(); err != nil {
		return keyringError(err)
	}
	// Record when this unlock began (non-secret) before the session exists,
	// so keep-alive never sees a session without its start.
	if err := writeSessionStart(s.runtimeDir, s.now()); err != nil {
		return keyringError(err)
	}
	sess := nativeSession{
		Key:     eph.String(),
		Expires: expires.Unix(),
	}
	raw, err := json.Marshal(sess)
	if err != nil {
		return keyringError(err)
	}
	if err := os.MkdirAll(s.runtimeDir, 0700); err != nil {
		return keyringError(err)
	}
	if err := atomicWriteSharedFile(filepath.Join(s.runtimeDir, nativeSessJSONFile), raw, 0600); err != nil {
		return keyringError(err)
	}
	if err := atomicWriteSharedFile(filepath.Join(s.runtimeDir, nativeSessAgeFile), buf.Bytes(), 0600); err != nil {
		return keyringError(err)
	}
	s.sessionIdent.Store(s.identity.Load())
	return nil
}

// renewNativeSessionExpiry slides the native session's expiry to expiry,
// keeping the same key, via an atomic 0600 rewrite. It only acts on a session
// that exists and is unexpired at now — it never creates or revives one — and
// never moves the expiry earlier: the shared instant the caller computed is
// always >= the current one, and an earlier value is ignored.
func renewNativeSessionExpiry(dir string, expiry, now time.Time) error {
	path := filepath.Join(dir, nativeSessJSONFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var sess nativeSession
	if err := json.Unmarshal(raw, &sess); err != nil {
		return err
	}
	if now.Unix() > sess.Expires {
		return errNativeLocked
	}
	if expiry.Unix() <= sess.Expires {
		return nil
	}
	sess.Expires = expiry.Unix()
	out, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	return atomicWriteSharedFile(path, out, 0600)
}

// loadSession unwraps the tmpfs session identity if present and unexpired.
// An expired session is unlinked — key material must not outlive its
// window. Corrupt sessions are left in place: seedSession writes the
// .json/.age pair as two atomic renames, so a torn pair is a mid-write
// window a concurrent reader must not mistake for dead files.
func (s *nativeStore) loadSession() error {
	raw, err := os.ReadFile(filepath.Join(s.runtimeDir, nativeSessJSONFile))
	if err != nil {
		return err
	}
	var sess nativeSession
	if err := json.Unmarshal(raw, &sess); err != nil {
		return err
	}
	if s.now().Unix() > sess.Expires {
		if rerr := s.unlinkSessionFiles(); rerr != nil {
			return fmt.Errorf("session expired (cleanup failed: %w)", rerr)
		}
		return errNativeLocked
	}
	sid, err := age.ParseX25519Identity(sess.Key)
	if err != nil {
		return err
	}
	enc, err := os.ReadFile(filepath.Join(s.runtimeDir, nativeSessAgeFile))
	if err != nil {
		return err
	}
	src, err := age.Decrypt(bytes.NewReader(enc), sid)
	if err != nil {
		return err
	}
	plain, err := io.ReadAll(src)
	if err != nil {
		return err
	}
	id, err := age.ParseX25519Identity(strings.TrimSpace(string(plain)))
	if err != nil {
		return err
	}
	s.identity.Store(id)
	s.sessionIdent.Store(id)
	return nil
}

// unlinkSessionFiles removes the tmpfs session pair, reporting removal
// failures so callers cannot mistake retained key material for scrubbed
// material. Missing files are not errors.
func (s *nativeStore) unlinkSessionFiles() error {
	return wipeNativeSessionFiles(s.runtimeDir)
}

func wipeNativeSessionFiles(dir string) error {
	return errors.Join(
		removeIfExists(filepath.Join(dir, nativeSessJSONFile)),
		removeIfExists(filepath.Join(dir, nativeSessAgeFile)),
	)
}

// wipeSession is the full lock for the native backend: drop the in-memory
// identity, remove the tmpfs session pair and the unlock-start record.
// Succeeds when the files are already gone.
func (s *nativeStore) wipeSession() error {
	s.identity.Store(nil)
	s.sessionIdent.Store(nil)
	return errors.Join(s.unlinkSessionFiles(), removeIfExists(sessionStartPath(s.runtimeDir)))
}

func removeIfExists(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// clearNativeSession removes the tmpfs session identity — called by
// `agent lock` so locking the agent also drops the unwrapped key path.
func (s *nativeStore) clearNativeSession() error {
	return s.wipeSession()
}

// --- init / file layer -----------------------------------------------------

// ensureInit loads the wrapped identity + public recipient, lazily creating
// them on a TTY first run. Non-TTY with no identity fails with a hint —
// agents never conjure the store.
func (s *nativeStore) ensureInit() error {
	if s.pub != nil {
		return nil
	}
	blob, err := s.readIdentity()
	if errors.Is(err, os.ErrNotExist) {
		return s.initFresh()
	}
	if err != nil {
		return keyringError(err)
	}
	s.identityEnc = blob
	if err := s.loadPub(); err != nil {
		// identity exists but identity.pub is missing/corrupt — a
		// torn init. Self-heal: unwrap the identity (prompt on TTY) and
		// rewrite the pub file from it, rather than wedging the store.
		return s.healPub()
	}
	return s.loadExtra()
}

// healPub recovers a torn init: unlock the identity, then derive and write
// the public recipient file. Needs the passphrase → prompt path only.
func (s *nativeStore) healPub() error {
	if err := s.ensureIdentity(); err != nil {
		return err
	}
	if err := atomicWriteFile(filepath.Join(s.dir, nativePubFile),
		[]byte(s.identity.Load().Recipient().String()+"\n"), 0600); err != nil {
		return keyringError(err)
	}
	s.pub = s.identity.Load().Recipient()
	return s.loadExtra()
}

// initFresh creates a new identity — the ONLY path that writes a passphrase-
// wrapped file. Needs a TTY (or an injected prompt); two prompts to confirm.
// The whole init runs under the store flock: two racing first-writers must
// not interleave the identity.age/identity.pub pair — a mismatched pair
// encrypts to a key nobody can unwrap (silent, permanent loss). A crash
// mid-pair is still possible and is covered by healPub.
func (s *nativeStore) initFresh() error {
	if s.prompt == nil {
		return newError("store_uninitialized",
			"run `omaseal get` once in a terminal to initialize the native store",
			errors.New("no identity at "+s.identityHint()))
	}
	// First-init prompts stay TTY-only — fail before touching the
	// filesystem so a non-TTY first-touch leaves no stray dir+lock.
	if !stdinIsTTY() {
		return newError("store_uninitialized",
			"run `omaseal get` once in a terminal to initialize the native store",
			errors.New("no tty"))
	}
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return keyringError(err)
	}
	lp := filepath.Join(s.dir, nativeLockFile)
	lf, err := os.OpenFile(lp, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return keyringError(err)
	}
	defer lf.Close()
	if err := lockFile(lf, lockExclusive); err != nil {
		return keyringError(err)
	}
	defer unlockFile(lf)

	// Re-check inside the lock — a racing process may have completed init
	// while we waited; adopt its identity, never overwrite. A torn pair
	// (identity present, pub missing/corrupt) heals through unlock.
	blob, err := s.readIdentity()
	if err == nil {
		s.identityEnc = blob
		if perr := s.loadPub(); perr != nil {
			return s.healPub()
		}
		return s.loadExtra()
	}
	if !errors.Is(err, os.ErrNotExist) {
		return keyringError(err)
	}
	// A public key without its identity means the identity is kept somewhere
	// else (the login Keychain) or was lost. A new one would replace the key
	// that the existing items are encrypted to.
	if _, err := os.Lstat(filepath.Join(s.dir, nativePubFile)); err == nil {
		return newError("store_uninitialized",
			"restore the identity, or move the native store directory aside",
			fmt.Errorf("%s exists but there is no identity at %s; not creating a new one over it", nativePubFile, s.identityHint()))
	} else if !errors.Is(err, os.ErrNotExist) {
		return keyringError(err)
	}

	pass, err := s.prompt("New OmaSeal passphrase (creates the native store)")
	if codeFromError(err) == "unlock_timeout" {
		return err
	}
	if err != nil || pass == "" {
		return newError("store_uninitialized", "passphrase required", errors.New("init aborted"))
	}
	confirm, err := s.prompt("Confirm passphrase")
	if codeFromError(err) == "unlock_timeout" {
		return err
	}
	if err != nil || confirm != pass {
		return newError("store_uninitialized", "passphrases did not match", errors.New("init aborted"))
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return keyringError(err)
	}
	wrapped, err := wrapNativeIdentity(id, pass)
	if err != nil {
		return keyringError(err)
	}
	if err := s.writeIdentity(wrapped); err != nil {
		return keyringError(err)
	}
	if err := atomicWriteFile(filepath.Join(s.dir, nativePubFile),
		[]byte(id.Recipient().String()+"\n"), 0600); err != nil {
		return keyringError(err)
	}
	s.identity.Store(id)
	s.identityEnc = wrapped
	s.pub = id.Recipient()
	return s.seedSession(unlockExpiryAt(s.now()))
}

func (s *nativeStore) loadPub() error {
	pb, err := os.ReadFile(filepath.Join(s.dir, nativePubFile))
	if err != nil {
		return keyringError(err)
	}
	r, err := age.ParseX25519Recipient(strings.TrimSpace(string(pb)))
	if err != nil {
		return keyringError(err)
	}
	s.pub = r
	return nil
}

// update serializes read-modify-write of store.json under flock — the
// audit-chain lesson: re-read inside the lock, never before.
func (s *nativeStore) update(fn func(*nativeDoc)) error {
	return s.updateErr(func(d *nativeDoc) error {
		fn(d)
		return nil
	})
}

// updateErr is update with a fallible callback: a non-nil return leaves
// store.json untouched (the rotation abort path).
func (s *nativeStore) updateErr(fn func(*nativeDoc) error) error {
	lp := filepath.Join(s.dir, nativeLockFile)
	lf, err := os.OpenFile(lp, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return keyringError(err)
	}
	defer lf.Close()
	if err := lockFile(lf, lockExclusive); err != nil {
		return keyringError(err)
	}
	defer unlockFile(lf)

	// s.replica was read when this instance was made; replica setup may have
	// run since, in another process.
	if err := refuseCommittedReplica(); err != nil {
		return err
	}
	d, err := s.read()
	if err != nil {
		return err
	}
	if err := fn(&d); err != nil {
		return err
	}
	raw, err := marshalNativeDoc(d)
	if err != nil {
		return keyringError(err)
	}
	return atomicWriteFile(filepath.Join(s.dir, nativeStoreFile), raw, 0600)
}

func (s *nativeStore) read() (nativeDoc, error) {
	d := nativeDoc{Items: map[string]nativeItem{}}
	raw, err := os.ReadFile(filepath.Join(s.dir, nativeStoreFile))
	if errors.Is(err, os.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return d, keyringError(err)
	}
	if len(raw) == 0 {
		return d, nil
	}
	d, err = parseNativeDoc(raw)
	if err != nil {
		return nativeDoc{Items: map[string]nativeItem{}}, err
	}
	return d, nil
}

// nativeRecord is one format-2 item: the map key is inlined so "items"
// can be a JSON array (incompatible with the pre-change map field).
type nativeRecord struct {
	Key      string          `json:"key"`
	CT       string          `json:"ct"`
	Created  int64           `json:"created"`
	Updated  int64           `json:"updated"`
	External bool            `json:"external,omitempty"`
	Versions []nativeVersion `json:"versions,omitempty"`
	Tomb     bool            `json:"tomb,omitempty"`
	LastV    int             `json:"last_v,omitempty"`
}

type nativeDocV2 struct {
	Format int            `json:"format"`
	Items  []nativeRecord `json:"items"`
}

func itemToRecord(key string, it nativeItem) nativeRecord {
	return nativeRecord{
		Key:      key,
		CT:       it.CT,
		Created:  it.Created,
		Updated:  it.Updated,
		External: it.External,
		Versions: it.Versions,
		Tomb:     it.Tomb,
		LastV:    it.LastV,
	}
}

func (r nativeRecord) item() nativeItem {
	return nativeItem{
		CT:       r.CT,
		Created:  r.Created,
		Updated:  r.Updated,
		External: r.External,
		Versions: r.Versions,
		Tomb:     r.Tomb,
		LastV:    r.LastV,
	}
}

func marshalNativeDoc(d nativeDoc) ([]byte, error) {
	keys := make([]string, 0, len(d.Items))
	for k := range d.Items {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	recs := make([]nativeRecord, 0, len(keys))
	for _, k := range keys {
		recs = append(recs, itemToRecord(k, d.Items[k]))
	}
	return json.Marshal(nativeDocV2{Format: nativeStoreFormat, Items: recs})
}

func parseNativeDoc(raw []byte) (nativeDoc, error) {
	d := nativeDoc{Items: map[string]nativeItem{}}
	var probe struct {
		Format int             `json:"format"`
		Items  json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return d, keyringError(err)
	}
	if probe.Format > nativeStoreFormat {
		return d, newError("unsupported_store_format", "upgrade omaseal",
			fmt.Errorf("store.json format %d is newer than this engine (supports up to %d)", probe.Format, nativeStoreFormat))
	}
	items := bytes.TrimSpace(probe.Items)
	if len(items) == 0 || string(items) == "null" {
		return d, nil
	}
	if items[0] == '[' {
		var recs []nativeRecord
		if err := json.Unmarshal(items, &recs); err != nil {
			return d, keyringError(err)
		}
		for _, r := range recs {
			if r.Key == "" {
				continue
			}
			d.Items[r.Key] = r.item()
		}
		return d, nil
	}
	// Format 1: {"items":{key: item, ...}}
	if err := json.Unmarshal(raw, &d); err != nil {
		return nativeDoc{Items: map[string]nativeItem{}}, keyringError(err)
	}
	if d.Items == nil {
		d.Items = map[string]nativeItem{}
	}
	return d, nil
}

// readIdentity / writeIdentity go through the configured holder so a
// Keychain-backed store never has to mention identity.age at the call
// site. A nil holder is treated as the file default.
func (s *nativeStore) holder() identityHolder {
	if s.ids == nil {
		s.ids = fileIdentityHolder{dir: s.dir}
	}
	return s.ids
}

func (s *nativeStore) readIdentity() ([]byte, error) {
	return s.holder().Read()
}

func (s *nativeStore) writeIdentity(blob []byte) error {
	return s.holder().Write(blob)
}

func (s *nativeStore) identityHint() string {
	if identityKindOf(s) == identityKindKeychain {
		return "login Keychain (" + keychainIdentityService + "/" + keychainIdentityAccount + ")"
	}
	return filepath.Join(s.dir, nativeIdentityFile)
}

func wrapNativeIdentity(id *age.X25519Identity, passphrase string) ([]byte, error) {
	r, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, r)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write([]byte(id.String())); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// atomicWriteFile is temp + fsync + rename — a crash leaves the prior
// coherent file, never a partial one.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if f, err := os.OpenFile(tmp, os.O_RDWR, 0); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
	return os.Rename(tmp, path)
}

// atomicWriteSharedFile is atomicWriteFile with a unique temp name per write,
// for runtime-dir session files the provider daemon and CLI processes can
// write at the same moment with no common lock: a shared fixed temp path
// would let one writer rename the other's file away. The runtime dir is
// tmpfs, so a temp orphaned by a crash dies at logout.
func atomicWriteSharedFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	_ = f.Sync()
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// nativePromptGUI is the masked-graphical-prompt seam for the store
// passphrase — tests stub it; real builds bind guiPromptDesc.
var nativePromptGUI = guiPromptDesc

// nativePassphrasePromptTTY reads the store passphrase on the TTY only.
// ensureIdentity binds this via s.prompt, preserving the invariant that
// implicit unlock-on-read never prompts non-TTY callers (agents, the panel's
// background `omaseal list`, pipes) — they take the locked path instead of a
// spontaneous dialog.
//
// The read is bounded by ttyPromptTimeout: a prompt nobody answers restores
// the terminal and returns unlock_timeout, so a forgotten terminal releases
// the unlock gate instead of holding it until the process dies. The
// abandoned read goroutine stays blocked on stdin; callers exit soon after.
func nativePassphrasePromptTTY(label string) (string, error) {
	if !stdinIsTTY() {
		return "", errors.New("no tty")
	}
	fd := int(os.Stdin.Fd())
	restore, err := ttySaveState(fd)
	if err != nil {
		return "", err
	}
	fmt.Fprintf(os.Stderr, "%s: ", label)
	type result struct {
		b   []byte
		err error
	}
	done := make(chan result, 1)
	read := ttyReadPassword // captured: the abandoned goroutine may outlive this call
	go func() {
		b, err := read(fd)
		done <- result{b, err}
	}()
	timer := time.NewTimer(ttyPromptTimeout)
	defer timer.Stop()
	select {
	case r := <-done:
		fmt.Fprintln(os.Stderr) // ReadPassword does not echo the newline
		if r.err != nil {
			return "", r.err
		}
		return string(r.b), nil
	case <-timer.C:
		restore()
		fmt.Fprintln(os.Stderr)
		fmt.Fprintf(os.Stderr, "passphrase prompt timed out after %s.\n", ttyPromptTimeout)
		return "", newError("unlock_timeout", "re-run the command and answer the passphrase prompt",
			errors.New("passphrase prompt timed out"))
	}
}

// ttyPromptTimeout bounds an unanswered TTY passphrase prompt; a package var
// so tests shorten it.
var ttyPromptTimeout = 2 * time.Minute

// ttyReadPassword and ttySaveState are the raw terminal seams: tests stub
// them so no test touches a real terminal.
var (
	ttyReadPassword = term.ReadPassword
	ttySaveState    = func(fd int) (func(), error) {
		st, err := term.GetState(fd)
		if err != nil {
			return nil, err
		}
		return func() { _ = term.Restore(fd, st) }, nil
	}
)

// nativePassphrasePrompt serves explicit user-driven unlock: the TTY when one
// exists, else a masked GUI prompt (pinentry or zenity) in a graphical
// session — that's what `agent unlock` invoked from a panel or launcher gets.
// Truly headless callers get "no tty" and take the locked path.
func nativePassphrasePrompt(label string) (string, error) {
	if stdinIsTTY() {
		return nativePassphrasePromptTTY(label)
	}
	if graphicalSession() {
		ctx, cancel := withPromptDeadline(context.Background())
		defer cancel()
		return nativePromptGUI(ctx, label+" (requested by "+requesterName()+")")
	}
	return "", errors.New("no tty")
}
