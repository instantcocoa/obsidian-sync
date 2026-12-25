// Package store is the SQLite-backed persistence layer: vaults, devices,
// invites, keybox rows, the op log, heads, and the blob index.
//
// All writes go through a single mutex plus BEGIN IMMEDIATE so that the
// compare-and-swap in AppendOps and the epoch bump in Rotate are serialised.
// Reads run concurrently under WAL.
package store

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound   = errors.New("not found")
	ErrConflict   = errors.New("conflict")
	ErrBadRequest = errors.New("bad request")
	ErrForbidden  = errors.New("forbidden")
)

type Store struct {
	db *sql.DB
	mu sync.Mutex // serialises write transactions
}

func Open(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_pragma=synchronous(FULL)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	// The database holds recovery_enc and its salt, every token hash, the
	// keybox and the ciphertext index: nothing another local user should read.
	// SQLite creates it, and its -wal and -shm siblings, with the process umask.
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(f, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// DB exposes the handle for tests that need to simulate an older database.
func (s *Store) DB() *sql.DB { return s.db }

const schema = `
CREATE TABLE IF NOT EXISTS vaults (
  id TEXT PRIMARY KEY,
  epoch INTEGER NOT NULL DEFAULT 1,
  seq INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  auth_hash BLOB
);
CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  vault_id TEXT NOT NULL REFERENCES vaults(id),
  name_enc BLOB,
  pub_kex BLOB,
  token_hash BLOB UNIQUE,
  recovery INTEGER NOT NULL DEFAULT 0,
  recovery_enc BLOB,
  recovery_salt BLOB,
  created_at INTEGER NOT NULL,
  last_seen INTEGER,
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS devices_vault ON devices(vault_id);
CREATE TABLE IF NOT EXISTS invites (
  token_hash BLOB PRIMARY KEY,
  vault_id TEXT NOT NULL REFERENCES vaults(id),
  keybox_enc BLOB NOT NULL,
  created_by TEXT,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE TABLE IF NOT EXISTS keybox (
  vault_id TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  recipient_id TEXT NOT NULL,
  wrapped BLOB NOT NULL,
  author_id TEXT,
  PRIMARY KEY (vault_id, epoch, recipient_id)
);
CREATE TABLE IF NOT EXISTS ops (
  vault_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  op_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  path_id TEXT NOT NULL,
  blob_id TEXT,
  meta_enc BLOB NOT NULL,
  meta_epoch INTEGER NOT NULL,
  base_seq INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (vault_id, seq),
  UNIQUE (vault_id, op_id)
);
CREATE INDEX IF NOT EXISTS ops_path ON ops(vault_id, path_id, seq);
CREATE INDEX IF NOT EXISTS ops_blob ON ops(vault_id, blob_id);
CREATE INDEX IF NOT EXISTS ops_created ON ops(vault_id, created_at);
CREATE INDEX IF NOT EXISTS ops_meta_epoch ON ops(vault_id, meta_epoch);
CREATE TABLE IF NOT EXISTS op_chunks (
  vault_id TEXT NOT NULL,
  blob_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  PRIMARY KEY (vault_id, blob_id, seq)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS heads (
  vault_id TEXT NOT NULL,
  path_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  PRIMARY KEY (vault_id, path_id)
);
CREATE TABLE IF NOT EXISTS blobs (
  vault_id TEXT NOT NULL,
  blob_id TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  ct_size INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (vault_id, blob_id)
);
CREATE INDEX IF NOT EXISTS blobs_epoch ON blobs(vault_id, epoch);
CREATE TABLE IF NOT EXISTS checkpoints (
  vault_id TEXT NOT NULL,
  id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  name_enc BLOB NOT NULL,
  device_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (vault_id, id)
);
CREATE TABLE IF NOT EXISTS links (
  token_hash BLOB PRIMARY KEY,
  kind TEXT NOT NULL,
  created_by TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  vault_id TEXT
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_credentials (
  id BLOB PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  cred BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  last_used INTEGER
);
CREATE TABLE IF NOT EXISTS admin_browsers (
  hash BLOB PRIMARY KEY,
  created_at INTEGER NOT NULL
);
`

func (s *Store) migrate() error {
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	// Columns added after the first release. SQLite has no ADD COLUMN IF NOT
	// EXISTS, so probe each one.
	for _, m := range []struct{ table, col, ddl string }{
		{"vaults", "auth_hash", "ALTER TABLE vaults ADD COLUMN auth_hash BLOB"},
		{"devices", "recovery_salt", "ALTER TABLE devices ADD COLUMN recovery_salt BLOB"},
		{"ops", "chunks", "ALTER TABLE ops ADD COLUMN chunks TEXT"},
	} {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, m.table, m.col).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := s.db.Exec(m.ddl); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---------- helpers ----------

func now() int64 { return time.Now().UnixMilli() }

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// NewToken returns a bearer token with the given prefix and its hash.
func NewToken(prefix string) (token string, hash []byte) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	token = prefix + base64.RawURLEncoding.EncodeToString(b)
	h := sha256.Sum256([]byte(token))
	return token, h[:]
}

func HashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// ValidHexID checks a 64-char lowercase hex identifier (HMAC-SHA-256 output).
func ValidHexID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func (s *Store) writeTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// ---------- vaults ----------

type Vault struct {
	ID        string `json:"vault_id"`
	Epoch     int64  `json:"epoch"`
	MinEpoch  int64  `json:"min_epoch"`
	Seq       int64  `json:"seq"`
	CreatedAt int64  `json:"created_at"`
	// HasAuth is false only for a vault from before vault authority existed
	// (DESIGN.md §5.8); such a vault accepts no writes until an admin runs
	// `obsync vault auth`.
	HasAuth bool `json:"has_auth"`
	// Devices is the live (unrevoked, non-recovery) device count; only
	// ListVaults fills it, for the operator.
	Devices int `json:"devices,omitempty"`
}

func (s *Store) CreateVault(ctx context.Context) (*Vault, error) {
	v := &Vault{ID: randomHex(16), Epoch: 1, MinEpoch: 1, CreatedAt: now()}
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO vaults(id, epoch, seq, created_at) VALUES(?,1,0,?)`, v.ID, v.CreatedAt)
		return err
	})
	return v, err
}

func (s *Store) GetVault(ctx context.Context, id string) (*Vault, error) {
	v := &Vault{}
	var ah []byte
	err := s.db.QueryRowContext(ctx, `SELECT id, epoch, seq, created_at, auth_hash FROM vaults WHERE id=?`, id).
		Scan(&v.ID, &v.Epoch, &v.Seq, &v.CreatedAt, &ah)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	v.HasAuth = len(ah) > 0
	v.MinEpoch, err = s.minEpoch(ctx, s.db, id, v.Epoch)
	return v, err
}

type queryer interface {
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

// ---------- vault authority ----------
//
// The vault authority token is derived by key holders from the current epoch
// key (HKDF, DESIGN.md §5.8) and presented on routes that can destroy or
// hand out data: rotation, ciphertext replacement, metadata replacement,
// recovery (re)installation and invites. The server stores only its hash, so
// a stolen device token alone (proxy logs, a copied data.json without keys)
// cannot lock the owner out or overwrite history. Rotation installs the hash
// for the next epoch at the same time, so a revoked device's old token stops
// working together with its old keys.

// EnsureVaultAuth installs the authority hash on first enrolment: only when
// the vault has none yet AND the caller is its only live device, so a
// token-only member of an older multi-device vault cannot claim it (an
// admin installs it there with SetVaultAuth). A matching token is accepted
// idempotently; a different one is refused.
func (s *Store) EnsureVaultAuth(ctx context.Context, vault, device, token string) error {
	if !validAuthToken(token) {
		return fmt.Errorf("%w: bad vault auth token", ErrBadRequest)
	}
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		var cur []byte
		if err := tx.QueryRowContext(ctx, `SELECT auth_hash FROM vaults WHERE id=?`, vault).Scan(&cur); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		h := HashToken(token)
		switch {
		case len(cur) == 0:
			var live int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE vault_id=? AND revoked_at IS NULL AND recovery=0`, vault).Scan(&live); err != nil {
				return err
			}
			// A genuine first enrolment happens before any op or blob exists.
			// A pre-§5.8 vault with one device and data in it is claimable
			// only by the admin, not by whoever holds that device's token.
			var seq, blobs int64
			if err := tx.QueryRowContext(ctx, `SELECT seq, (SELECT COUNT(*) FROM blobs WHERE vault_id=vaults.id) FROM vaults WHERE id=?`, vault).Scan(&seq, &blobs); err != nil {
				return err
			}
			if live != 1 || seq != 0 || blobs != 0 || !s.deviceLiveTx(ctx, tx, device, vault) {
				return fmt.Errorf("%w: vault authority can only be claimed by the first device before any data exists; an admin sets it for older vaults", ErrForbidden)
			}
			_, err := tx.ExecContext(ctx, `UPDATE vaults SET auth_hash=? WHERE id=?`, h, vault)
			return err
		case subtle.ConstantTimeCompare(cur, h) == 1:
			return nil
		default:
			return fmt.Errorf("%w: vault authority already set", ErrConflict)
		}
	})
}

func (s *Store) deviceLiveTx(ctx context.Context, tx *sql.Tx, device, vault string) bool {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE id=? AND vault_id=? AND revoked_at IS NULL AND recovery=0`, device, vault).Scan(&n); err != nil {
		return false
	}
	return n == 1
}

// Actor is the device behind a write, re-checked inside the write
// transaction. The handler authenticated it before reading the body; a
// device revoked, or an authority token retired by a rotation, while a long
// request was still being read must not land that write afterwards.
type Actor struct {
	Device string
	Auth   string
}

func (s *Store) actorLiveTx(ctx context.Context, tx *sql.Tx, vault string, by Actor) error {
	if !s.deviceLiveTx(ctx, tx, by.Device, vault) {
		return fmt.Errorf("%w: device revoked", ErrForbidden)
	}
	var cur []byte
	if err := tx.QueryRowContext(ctx, `SELECT auth_hash FROM vaults WHERE id=?`, vault).Scan(&cur); err != nil {
		return err
	}
	if len(cur) > 0 && subtle.ConstantTimeCompare(cur, HashToken(by.Auth)) != 1 {
		return fmt.Errorf("%w: vault authority changed", ErrForbidden)
	}
	return nil
}

// SetVaultAuth installs or replaces the authority hash unconditionally. For
// the administrator: migrating a vault created before §5.8 existed (the
// token is shown in the plugin's settings on any device holding the keys),
// or resetting after a mishap.
func (s *Store) SetVaultAuth(ctx context.Context, vault, token string) error {
	if !validAuthToken(token) {
		return fmt.Errorf("%w: bad vault auth token", ErrBadRequest)
	}
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE vaults SET auth_hash=? WHERE id=?`, HashToken(token), vault)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// CheckVaultAuth reports whether token is the vault's current authority
// token. A vault with no authority yet (legacy) accepts nothing: the first
// device to call EnsureVaultAuth sets it.
func (s *Store) CheckVaultAuth(ctx context.Context, vault, token string) (bool, error) {
	if !validAuthToken(token) {
		return false, nil
	}
	var cur []byte
	err := s.db.QueryRowContext(ctx, `SELECT auth_hash FROM vaults WHERE id=?`, vault).Scan(&cur)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	return len(cur) > 0 && subtle.ConstantTimeCompare(cur, HashToken(token)) == 1, nil
}

// validAuthToken accepts "va_" plus 32..128 base64url/hex characters.
func validAuthToken(t string) bool {
	if !strings.HasPrefix(t, "va_") || len(t) < 35 || len(t) > 131 {
		return false
	}
	for _, c := range t[3:] {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// DeviceLive reports whether a device id still has a valid, unrevoked token.
func (s *Store) DeviceLive(ctx context.Context, id string) bool {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE id=? AND revoked_at IS NULL AND token_hash IS NOT NULL`, id).Scan(&n); err != nil {
		return false
	}
	return n == 1
}

// minEpoch is the lowest epoch any stored ciphertext still uses. Once it
// equals the current epoch, keys for older epochs may be discarded.
func (s *Store) minEpoch(ctx context.Context, q queryer, vault string, cur int64) (int64, error) {
	var mb, mo sql.NullInt64
	if err := q.QueryRowContext(ctx, `SELECT MIN(epoch) FROM blobs WHERE vault_id=?`, vault).Scan(&mb); err != nil {
		return 0, err
	}
	if err := q.QueryRowContext(ctx, `SELECT MIN(meta_epoch) FROM ops WHERE vault_id=?`, vault).Scan(&mo); err != nil {
		return 0, err
	}
	m := cur
	if mb.Valid && mb.Int64 < m {
		m = mb.Int64
	}
	if mo.Valid && mo.Int64 < m {
		m = mo.Int64
	}
	return m, nil
}

// ListVaults is for the operator (CLI and admin page): every vault with its
// live device count. Devices never see it.
func (s *Store) ListVaults(ctx context.Context) ([]Vault, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, epoch, seq, created_at, auth_hash IS NOT NULL,
		(SELECT COUNT(*) FROM devices d WHERE d.vault_id=vaults.id AND d.revoked_at IS NULL AND d.recovery=0)
		FROM vaults ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Vault{}
	for rows.Next() {
		var v Vault
		if err := rows.Scan(&v.ID, &v.Epoch, &v.Seq, &v.CreatedAt, &v.HasAuth, &v.Devices); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ---------- devices ----------

type Device struct {
	ID        string `json:"id"`
	VaultID   string `json:"vault_id"`
	NameEnc   []byte `json:"name_enc"`
	PubKex    []byte `json:"pub_kex"`
	Recovery  bool   `json:"recovery"`
	CreatedAt int64  `json:"created_at"`
	LastSeen  *int64 `json:"last_seen"`
	RevokedAt *int64 `json:"revoked_at"`
}

// AuthDevice resolves a bearer token to a live device and bumps last_seen.
func (s *Store) AuthDevice(ctx context.Context, token string) (*Device, error) {
	d := &Device{}
	var rec int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, vault_id, name_enc, pub_kex, recovery, created_at, last_seen, revoked_at FROM devices WHERE token_hash=?`,
		HashToken(token)).Scan(&d.ID, &d.VaultID, &d.NameEnc, &d.PubKex, &rec, &d.CreatedAt, &d.LastSeen, &d.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrForbidden
	}
	if err != nil {
		return nil, err
	}
	if d.RevokedAt != nil {
		return nil, ErrForbidden
	}
	// The recovery identity's token is the passphrase-derived rc_ token: it
	// is a bearer for POST /recovery/join only, never a device on read routes
	// (a passphrase holder reads the vault by enrolling, visibly, not by
	// borrowing the pseudo-device's row).
	if rec == 1 {
		return nil, ErrForbidden
	}
	d.Recovery = rec == 1
	// last_seen is advisory; throttle to once a minute to avoid write churn.
	if d.LastSeen == nil || now()-*d.LastSeen > 60_000 {
		_ = s.writeTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE devices SET last_seen=? WHERE id=?`, now(), d.ID)
			return err
		})
	}
	return d, nil
}

// MaxOpenInvites bounds a vault's unused, unexpired invites.
const MaxOpenInvites = 20

// RosterHash is a short fingerprint of the vault's live device ids, carried
// in every feed so a device learns of a new member without polling /devices.
func (s *Store) RosterHash(ctx context.Context, vault string) (string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM devices WHERE vault_id=? AND revoked_at IS NULL ORDER BY id`, vault)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	h := sha256.New()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return "", err
		}
		h.Write([]byte(id))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16], rows.Err()
}

// MaxMetaEnc bounds one op's encrypted metadata: 16 KiB holds the longest
// allowed path many times over.
const MaxMetaEnc = 16 << 10

// metaHeaderMatches checks the one plaintext field of meta_enc the server
// can read: its 4-byte little-endian epoch header, which every client
// decrypts by. A row whose header names an epoch no device holds would
// throw out of every client's pull; the row's meta_epoch is validated
// against the vault, so the header must agree with it.
func metaHeaderMatches(metaEnc []byte, metaEpoch int64) error {
	if len(metaEnc) < 32 {
		return fmt.Errorf("%w: meta_enc too short", ErrBadRequest)
	}
	if hdr := int64(binary.LittleEndian.Uint32(metaEnc[:4])); hdr != metaEpoch {
		return fmt.Errorf("%w: meta_enc header epoch %d does not match meta_epoch %d", ErrBadRequest, hdr, metaEpoch)
	}
	return nil
}

// MaxOpaque bounds the other client-supplied ciphertexts the server stores
// and hands to every device: a device name and a keybox row (about 60 and
// 125 bytes in practice).
const MaxOpaque = 4 << 10

// LiveDeviceCount is the number of enrolled, unrevoked devices (recovery identities included).
func (s *Store) LiveDeviceCount(ctx context.Context, vault string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE vault_id=? AND revoked_at IS NULL`, vault).Scan(&n)
	return n, err
}

// SetDeviceName lets a device (re)name itself once it holds the vault keys.
func (s *Store) SetDeviceName(ctx context.Context, vault string, by Actor, nameEnc []byte) error {
	if len(nameEnc) == 0 || len(nameEnc) > MaxOpaque {
		return fmt.Errorf("%w: bad name_enc", ErrBadRequest)
	}
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		if err := s.actorLiveTx(ctx, tx, vault, by); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE devices SET name_enc=? WHERE id=? AND vault_id=?`, nameEnc, by.Device, vault)
		return err
	})
}

// validPubKex is the shape every enrolment path requires of a device's
// key-exchange public key: an uncompressed P-256 point, 65 bytes. The server
// never uses it, but it stores it for every member to download, so it must
// not be a 60 KiB blob a stranger with an invite link planted.
func validPubKex(pubKex []byte) bool {
	if len(pubKex) != 65 {
		return false
	}
	// A 65-byte string that is not a point on the curve would be stored, and
	// the owner's next rotation would throw importing it with no hint which
	// device; the curve check costs one call here.
	_, err := ecdh.P256().NewPublicKey(pubKex)
	return err == nil
}

func (s *Store) ListDevices(ctx context.Context, vault string) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, vault_id, name_enc, pub_kex, recovery, created_at, last_seen, revoked_at FROM devices WHERE vault_id=? ORDER BY created_at`, vault)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		var rec int
		if err := rows.Scan(&d.ID, &d.VaultID, &d.NameEnc, &d.PubKex, &rec, &d.CreatedAt, &d.LastSeen, &d.RevokedAt); err != nil {
			return nil, err
		}
		d.Recovery = rec == 1
		out = append(out, d)
	}
	return out, rows.Err()
}

// ---------- invites ----------

type Invite struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
}

// CreateInvite mints a one-time invite. `by` is the inviting device; an
// empty Actor is accepted only so tests can model a vault whose rows were
// written by an older server. A device is re-checked inside the
// transaction like every other writer: an invite minted by a device whose
// revocation landed while its request was in flight would outlive the
// rotation (rotation ends only the invites that exist when it runs) and
// enrol a fresh device after its creator was removed.
func (s *Store) CreateInvite(ctx context.Context, vault string, by Actor, keyboxEnc []byte, ttl time.Duration) (*Invite, error) {
	token, hash := NewToken("in_")
	inv := &Invite{Token: token, ExpiresAt: now() + ttl.Milliseconds()}
	createdBy := by.Device
	if createdBy == "" {
		createdBy = "legacy"
	}
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		if by.Device != "" {
			if err := s.actorLiveTx(ctx, tx, vault, by); err != nil {
				return err
			}
		}
		// A member can mint invites freely, each with a 1 MiB keybox; bound
		// the unused ones so a trusted party cannot fill the disk with them.
		var open int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM invites WHERE vault_id=? AND used_at IS NULL AND expires_at>?`, vault, now()).Scan(&open); err != nil {
			return err
		}
		if open >= MaxOpenInvites {
			return fmt.Errorf("%w: %d unused invites already; wait for them to expire or rotate the keys", ErrConflict, open)
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO invites(token_hash, vault_id, keybox_enc, created_by, expires_at) VALUES(?,?,?,?,?)`,
			hash, vault, keyboxEnc, createdBy, inv.ExpiresAt)
		return err
	})
	return inv, err
}

type Redeemed struct {
	DeviceID    string `json:"device_id"`
	DeviceToken string `json:"device_token"`
	VaultID     string `json:"vault_id"`
	Epoch       int64  `json:"epoch"`
	KeyboxEnc   []byte `json:"keybox_enc"`
}

// RedeemInvite consumes a one-time invite and enrols a device.
func (s *Store) RedeemInvite(ctx context.Context, token string, pubKex, nameEnc []byte) (*Redeemed, error) {
	if !validPubKex(pubKex) {
		return nil, fmt.Errorf("%w: pub_kex must be a 65-byte P-256 point", ErrBadRequest)
	}
	if len(nameEnc) > MaxOpaque {
		return nil, fmt.Errorf("%w: name_enc too large", ErrBadRequest)
	}
	hash := HashToken(token)
	out := &Redeemed{}
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		var expires int64
		var used sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT vault_id, keybox_enc, expires_at, used_at FROM invites WHERE token_hash=?`, hash).
			Scan(&out.VaultID, &out.KeyboxEnc, &expires, &used)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && (used.Valid || expires < now())) {
			return ErrForbidden
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT epoch FROM vaults WHERE id=?`, out.VaultID).Scan(&out.Epoch); err != nil {
			return err
		}
		devToken, devHash := NewToken("dv_")
		out.DeviceID = randomHex(16)
		out.DeviceToken = devToken
		if _, err := tx.ExecContext(ctx, `INSERT INTO devices(id, vault_id, name_enc, pub_kex, token_hash, created_at) VALUES(?,?,?,?,?,?)`,
			out.DeviceID, out.VaultID, nameEnc, pubKex, devHash, now()); err != nil {
			return err
		}
		// One-time: mark used and drop the key material.
		_, err = tx.ExecContext(ctx, `UPDATE invites SET used_at=?, keybox_enc=X'' WHERE token_hash=?`, now(), hash)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ---------- keybox ----------

type KeyboxRow struct {
	Epoch       int64  `json:"epoch"`
	RecipientID string `json:"recipient_id"`
	Wrapped     []byte `json:"wrapped"`
	AuthorID    string `json:"author_id,omitempty"`
}

func (s *Store) GetKeybox(ctx context.Context, vault, recipient string) ([]KeyboxRow, error) {
	v, err := s.GetVault(ctx, vault)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT epoch, recipient_id, wrapped, author_id FROM keybox WHERE vault_id=? AND recipient_id=? AND epoch>=? ORDER BY epoch`,
		vault, recipient, v.MinEpoch)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KeyboxRow{}
	for rows.Next() {
		var r KeyboxRow
		var author sql.NullString
		if err := rows.Scan(&r.Epoch, &r.RecipientID, &r.Wrapped, &author); err != nil {
			return nil, err
		}
		r.AuthorID = author.String
		out = append(out, r)
	}
	return out, rows.Err()
}

// PutKeybox lets an enrolled device write rows for epochs up to the current
// one, addressed to itself (self-enrolment after an invite) or to a recovery
// identity (wrapping keys to a new passphrase). Rows for any other device
// are refused and rows for a recovery identity are insert-only, so no
// member can blank out another device's or the recovery identity's keys.
func (s *Store) PutKeybox(ctx context.Context, vault, author string, rows []KeyboxRow) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		var cur int64
		if err := tx.QueryRowContext(ctx, `SELECT epoch FROM vaults WHERE id=?`, vault).Scan(&cur); err != nil {
			return err
		}
		for _, r := range rows {
			if r.Epoch < 1 || r.Epoch > cur || len(r.Wrapped) == 0 || len(r.Wrapped) > MaxOpaque {
				return fmt.Errorf("%w: bad keybox row", ErrBadRequest)
			}
			var n, rec int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(recovery),0) FROM devices WHERE id=? AND vault_id=? AND revoked_at IS NULL`, r.RecipientID, vault).Scan(&n, &rec); err != nil {
				return err
			}
			if n == 0 {
				return fmt.Errorf("%w: unknown recipient %s", ErrBadRequest, r.RecipientID)
			}
			switch {
			case r.RecipientID == author:
				// A device's own rows are written once, at enrolment; rotation rows
				// arrive through POST /rotate. Replacing an existing row would let a
				// token thief lock the real device out of its epoch key, so a
				// different row for an existing epoch is refused (the same bytes
				// again, a retried enrolment, are a no-op).
				var existing []byte
				err := tx.QueryRowContext(ctx, `SELECT wrapped FROM keybox WHERE vault_id=? AND epoch=? AND recipient_id=?`, vault, r.Epoch, r.RecipientID).Scan(&existing)
				switch {
				case err == nil && bytes.Equal(existing, r.Wrapped):
					continue
				case err == nil:
					return fmt.Errorf("%w: keybox row for epoch %d already exists", ErrConflict, r.Epoch)
				case err != sql.ErrNoRows:
					return err
				}
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO keybox(vault_id, epoch, recipient_id, wrapped, author_id) VALUES(?,?,?,?,?)`,
					vault, r.Epoch, r.RecipientID, r.Wrapped, author); err != nil {
					return err
				}
			case rec == 1:
				res, err := tx.ExecContext(ctx,
					`INSERT INTO keybox(vault_id, epoch, recipient_id, wrapped, author_id) VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING`,
					vault, r.Epoch, r.RecipientID, r.Wrapped, author)
				if err != nil {
					return err
				}
				if k, _ := res.RowsAffected(); k == 0 {
					return fmt.Errorf("%w: keybox row for recovery identity epoch %d already exists", ErrConflict, r.Epoch)
				}
			default:
				return fmt.Errorf("%w: a device may only write keybox rows for itself or a recovery identity", ErrForbidden)
			}
		}
		return nil
	})
}

// Rotate advances the vault to epoch, revokes the listed devices, and stores
// the new epoch's keybox rows. The keybox must cover every device that will
// remain live (including a recovery identity), so nobody is locked out.
func (s *Store) Rotate(ctx context.Context, vault string, by Actor, epoch int64, revoke []string, rows []KeyboxRow, authNext string) error {
	author := by.Device
	if !validAuthToken(authNext) {
		return fmt.Errorf("%w: auth_next (vault authority token for the new epoch) required", ErrBadRequest)
	}
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		if err := s.actorLiveTx(ctx, tx, vault, by); err != nil {
			return err
		}
		var cur int64
		if err := tx.QueryRowContext(ctx, `SELECT epoch FROM vaults WHERE id=?`, vault).Scan(&cur); err != nil {
			return err
		}
		// An unused invite minted before this rotation carries the keys being
		// retired (and K_id) and would still enrol a device afterwards; the
		// documented answer to a leaked link is "rotate", so rotation ends them.
		if _, err := tx.ExecContext(ctx, `UPDATE invites SET used_at=?, keybox_enc=X'' WHERE vault_id=? AND used_at IS NULL`, now(), vault); err != nil {
			return err
		}
		if epoch != cur+1 {
			return fmt.Errorf("%w: expected epoch %d", ErrConflict, cur+1)
		}
		revoked := map[string]bool{}
		for _, id := range revoke {
			if id == author {
				return fmt.Errorf("%w: cannot revoke self", ErrBadRequest)
			}
			revoked[id] = true
		}
		covered := map[string]bool{}
		for _, r := range rows {
			if r.Epoch != epoch || len(r.Wrapped) == 0 || len(r.Wrapped) > MaxOpaque {
				return fmt.Errorf("%w: keybox rows must be for epoch %d", ErrBadRequest, epoch)
			}
			covered[r.RecipientID] = true
		}
		live, err := tx.QueryContext(ctx, `SELECT id FROM devices WHERE vault_id=? AND revoked_at IS NULL`, vault)
		if err != nil {
			return err
		}
		var liveIDs []string
		for live.Next() {
			var id string
			if err := live.Scan(&id); err != nil {
				live.Close()
				return err
			}
			liveIDs = append(liveIDs, id)
		}
		live.Close()
		liveSet := map[string]bool{}
		for _, id := range liveIDs {
			liveSet[id] = true
			if revoked[id] {
				continue
			}
			if !covered[id] {
				return fmt.Errorf("%w: keybox missing recipient %s", ErrBadRequest, id)
			}
		}
		for id := range covered {
			if revoked[id] {
				return fmt.Errorf("%w: keybox addresses revoked device %s", ErrBadRequest, id)
			}
			// Same rule as PutKeybox: rows only for live devices of this vault.
			// A row for an unknown id or a device revoked by an earlier
			// rotation is dead storage and breaks "keybox matches roster".
			if !liveSet[id] {
				return fmt.Errorf("%w: keybox addresses %s, which is not a live device of this vault", ErrBadRequest, id)
			}
		}
		for id := range revoked {
			if _, err := tx.ExecContext(ctx, `UPDATE devices SET revoked_at=?, token_hash=NULL WHERE id=? AND vault_id=?`, now(), id, vault); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM keybox WHERE vault_id=? AND recipient_id=?`, vault, id); err != nil {
				return err
			}
		}
		for _, r := range rows {
			if _, err := tx.ExecContext(ctx, `INSERT INTO keybox(vault_id, epoch, recipient_id, wrapped, author_id) VALUES(?,?,?,?,?)`,
				vault, r.Epoch, r.RecipientID, r.Wrapped, author); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE vaults SET epoch=?, auth_hash=? WHERE id=?`, epoch, HashToken(authNext), vault)
		return err
	})
}

// ---------- recovery ----------

// RecoveryInfo is what an unauthenticated joiner may learn: enough to run
// the passphrase KDF, nothing to attack offline. The wrapped private key
// itself is released only on presentation of the derived auth token
// (RecoveryJoin), so every passphrase guess costs an online request.
type RecoveryInfo struct {
	DeviceID string `json:"device_id"`
	PubKex   []byte `json:"pub_kex"`
	Salt     []byte `json:"salt"`
}

// SetRecovery installs (or replaces) the recovery identity: a pseudo-device
// whose private key is stored passphrase-wrapped, plus an auth token derived
// client-side from the same passphrase.
func (s *Store) SetRecovery(ctx context.Context, vault string, by Actor, pubKex, recoveryEnc, salt []byte, authToken string) (string, error) {
	if !validPubKex(pubKex) || len(recoveryEnc) == 0 || len(recoveryEnc) > MaxOpaque || len(salt) < 8 || len(salt) > 64 || !strings.HasPrefix(authToken, "rc_") {
		return "", fmt.Errorf("%w: pub_kex (65 bytes), recovery_enc, salt and rc_ auth required", ErrBadRequest)
	}
	id := randomHex(16)
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		if err := s.actorLiveTx(ctx, tx, vault, by); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE devices SET revoked_at=?, token_hash=NULL WHERE vault_id=? AND recovery=1 AND revoked_at IS NULL`, now(), vault); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM keybox WHERE vault_id=? AND recipient_id IN (SELECT id FROM devices WHERE vault_id=? AND recovery=1 AND revoked_at IS NOT NULL)`, vault, vault); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO devices(id, vault_id, pub_kex, token_hash, recovery, recovery_enc, recovery_salt, created_at) VALUES(?,?,?,?,1,?,?,?)`,
			id, vault, pubKex, HashToken(authToken), recoveryEnc, salt, now())
		return err
	})
	return id, err
}

func (s *Store) GetRecovery(ctx context.Context, vault string) (*RecoveryInfo, error) {
	r := &RecoveryInfo{}
	err := s.db.QueryRowContext(ctx, `SELECT id, pub_kex, recovery_salt FROM devices WHERE vault_id=? AND recovery=1 AND revoked_at IS NULL`, vault).
		Scan(&r.DeviceID, &r.PubKex, &r.Salt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

// RecoveryJoin enrols a new device after it proved knowledge of the recovery
// passphrase (by presenting the derived auth token). It returns the keybox
// rows addressed to the recovery identity so the joiner can unwrap them.
func (s *Store) RecoveryJoin(ctx context.Context, vault, authToken string, pubKex, nameEnc []byte) (*Redeemed, []KeyboxRow, []byte, error) {
	if !validPubKex(pubKex) {
		return nil, nil, nil, fmt.Errorf("%w: pub_kex must be a 65-byte P-256 point", ErrBadRequest)
	}
	if len(nameEnc) > MaxOpaque {
		return nil, nil, nil, fmt.Errorf("%w: name_enc too large", ErrBadRequest)
	}
	out := &Redeemed{VaultID: vault}
	var recID string
	var recoveryEnc []byte
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT id, recovery_enc FROM devices WHERE vault_id=? AND recovery=1 AND revoked_at IS NULL AND token_hash=?`, vault, HashToken(authToken)).Scan(&recID, &recoveryEnc)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrForbidden
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT epoch FROM vaults WHERE id=?`, vault).Scan(&out.Epoch); err != nil {
			return err
		}
		devToken, devHash := NewToken("dv_")
		out.DeviceID = randomHex(16)
		out.DeviceToken = devToken
		_, err = tx.ExecContext(ctx, `INSERT INTO devices(id, vault_id, name_enc, pub_kex, token_hash, created_at) VALUES(?,?,?,?,?,?)`,
			out.DeviceID, vault, nameEnc, pubKex, devHash, now())
		return err
	})
	if err != nil {
		return nil, nil, nil, err
	}
	rows, err := s.GetKeybox(ctx, vault, recID)
	return out, rows, recoveryEnc, err
}

// ---------- blobs ----------

type BlobInfo struct {
	BlobID    string `json:"blob_id"`
	Epoch     int64  `json:"epoch"`
	CtSize    int64  `json:"ct_size"`
	CreatedAt int64  `json:"created_at"`
}

func (s *Store) GetBlob(ctx context.Context, vault, id string) (*BlobInfo, error) {
	b := &BlobInfo{}
	err := s.db.QueryRowContext(ctx, `SELECT blob_id, epoch, ct_size, created_at FROM blobs WHERE vault_id=? AND blob_id=?`, vault, id).
		Scan(&b.BlobID, &b.Epoch, &b.CtSize, &b.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

// UpsertBlob records a blob. Returns (stored=true) when the caller's bytes
// should be kept, or (false) when an equal-or-newer epoch already exists and
// the upload is a no-op.
//
// `replace` lets a key holder overwrite an existing record at the same epoch
// (repairing a blob whose stored bytes turned out to be undecryptable).
func (s *Store) UpsertBlob(ctx context.Context, vault, id string, by Actor, epoch, ctSize int64, replace bool) (stored bool, err error) {
	err = s.writeTx(ctx, func(tx *sql.Tx) error {
		if err := s.actorLiveTx(ctx, tx, vault, by); err != nil {
			return err
		}
		// The epoch window is re-read here, not only before the body: an
		// upload held open across a re-encryption could otherwise land a row
		// at an epoch the vault has since retired and pull min_epoch back.
		var vaultEpoch int64
		if err := tx.QueryRowContext(ctx, `SELECT epoch FROM vaults WHERE id=?`, vault).Scan(&vaultEpoch); err != nil {
			return err
		}
		minEpoch, merr := s.minEpoch(ctx, tx, vault, vaultEpoch)
		if merr != nil {
			return merr
		}
		if epoch < minEpoch || epoch > vaultEpoch {
			return fmt.Errorf("%w: blob epoch %d outside [%d,%d]", ErrBadRequest, epoch, minEpoch, vaultEpoch)
		}
		var cur sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT epoch FROM blobs WHERE vault_id=? AND blob_id=?`, vault, id).Scan(&cur); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if cur.Valid && (cur.Int64 > epoch || (cur.Int64 == epoch && !replace)) {
			stored = false
			return nil
		}
		stored = true
		_, err := tx.ExecContext(ctx,
			`INSERT INTO blobs(vault_id, blob_id, epoch, ct_size, created_at) VALUES(?,?,?,?,?)
			 ON CONFLICT(vault_id, blob_id) DO UPDATE SET epoch=excluded.epoch, ct_size=excluded.ct_size, created_at=excluded.created_at`,
			vault, id, epoch, ctSize, now())
		return err
	})
	return stored, err
}

// DropOrphanBlob removes a blob's index row because its file is gone (a GC
// that raced a re-upload, or a crash between the two). With the row gone the
// client's next missing check asks for the bytes again, which is the only
// way back from "index says present, file missing".
func (s *Store) DropOrphanBlob(ctx context.Context, vault, id string) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM blobs WHERE vault_id=? AND blob_id=?`, vault, id)
		return err
	})
}

func (s *Store) MissingBlobs(ctx context.Context, vault string, ids []string) ([]string, error) {
	missing := []string{}
	for _, id := range ids {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM blobs WHERE vault_id=? AND blob_id=?`, vault, id).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			missing = append(missing, id)
		}
	}
	return missing, nil
}

func (s *Store) BlobsBelowEpoch(ctx context.Context, vault string, epoch int64, limit int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT blob_id FROM blobs WHERE vault_id=? AND epoch<? ORDER BY created_at LIMIT ?`, vault, epoch, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ---------- ops ----------

type Op struct {
	Seq      int64   `json:"seq"`
	OpID     string  `json:"op_id"`
	DeviceID string  `json:"device_id"`
	PathID   string  `json:"path_id"`
	BlobID   *string `json:"blob_id"` // nil = deletion
	// Chunks, when present, are the blobs that hold this version's content in
	// order (a large file split by the client, 1.0); BlobID is then the
	// content id of the whole file and no blob is stored under it. The list
	// is not secret (sizes are visible anyway) and not trusted by clients,
	// which check the reassembled content against BlobID; the server needs
	// it to know which blobs a version keeps alive.
	Chunks []string `json:"chunks,omitempty"`
	// Chunked marks an op whose chunk list was left out of a listing (the
	// history pages); GET /v1/vaults/{v}/ops/{seq} returns it whole.
	Chunked   bool   `json:"chunked,omitempty"`
	MetaEnc   []byte `json:"meta_enc"`
	MetaEpoch int64  `json:"meta_epoch"`
	BaseSeq   int64  `json:"base_seq"`
	CreatedAt int64  `json:"created_at"`
}

type OpResult struct {
	OpID     string `json:"op_id"`
	Seq      int64  `json:"seq,omitempty"`
	Conflict *Op    `json:"conflict,omitempty"`
	Error    string `json:"error,omitempty"`
	// CreatedAt is the server's timestamp for an accepted op. Clients keep
	// it so that, after a server restore, "which side is newer" is decided
	// on one clock (DESIGN.md §6.8).
	CreatedAt int64 `json:"created_at,omitempty"`
}

// OpIDAt returns the op_id stored at seq, or "" when no such op exists. A
// client passes the id it last saw with its cursor; a mismatch means the
// log was restored from a backup and the sequence numbers no longer mean
// what the client thinks.
func (s *Store) OpIDAt(ctx context.Context, vault string, seq int64) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT op_id FROM ops WHERE vault_id=? AND seq=?`, vault, seq).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

const opCols = `seq, op_id, device_id, path_id, blob_id, meta_enc, meta_epoch, base_seq, created_at, chunks`

// MaxChunks bounds the chunk list of one op (about 4 GiB at the client's
// average chunk size; the row stays under 300 KiB).
const MaxChunks = 4096

func joinChunks(c []string) any {
	if len(c) == 0 {
		return nil
	}
	return strings.Join(c, "")
}

func splitChunks(s sql.NullString) []string {
	if !s.Valid || len(s.String) == 0 || len(s.String)%64 != 0 {
		return nil
	}
	out := make([]string, 0, len(s.String)/64)
	for i := 0; i < len(s.String); i += 64 {
		out = append(out, s.String[i:i+64])
	}
	return out
}

func scanOp(sc interface{ Scan(...any) error }, extra ...any) (Op, error) {
	var o Op
	var blob, chunks sql.NullString
	dst := append([]any{&o.Seq, &o.OpID, &o.DeviceID, &o.PathID, &blob, &o.MetaEnc, &o.MetaEpoch, &o.BaseSeq, &o.CreatedAt, &chunks}, extra...)
	err := sc.Scan(dst...)
	if blob.Valid {
		b := blob.String
		o.BlobID = &b
	}
	o.Chunks = splitChunks(chunks)
	return o, err
}

// contentPresent reports whether every blob an op's content needs is stored:
// its chunks when it has any, otherwise the blob under its id.
func contentPresent(ctx context.Context, tx *sql.Tx, vault string, o Op) (bool, error) {
	ids := o.Chunks
	if len(ids) == 0 {
		if o.BlobID == nil {
			return true, nil
		}
		ids = []string{*o.BlobID}
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM blobs WHERE vault_id=? AND blob_id=?`, vault, id).Scan(&n); err != nil {
			return false, err
		}
		if n == 0 {
			return false, nil
		}
	}
	return true, nil
}

// insertOp writes the op row and, for a chunked version, the rows that keep
// its chunks alive.
func insertOp(ctx context.Context, tx *sql.Tx, vault string, seq int64, device string, o Op, baseSeq, ts int64) error {
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO ops(vault_id, seq, op_id, device_id, path_id, blob_id, meta_enc, meta_epoch, base_seq, created_at, chunks) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		vault, seq, o.OpID, device, o.PathID, o.BlobID, o.MetaEnc, o.MetaEpoch, baseSeq, ts, joinChunks(o.Chunks)); err != nil {
		return err
	}
	for _, id := range o.Chunks {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO op_chunks(vault_id, blob_id, seq) VALUES(?,?,?)`, vault, id, seq); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) GetOp(ctx context.Context, vault string, seq int64) (*Op, error) {
	o, err := scanOp(s.db.QueryRowContext(ctx, `SELECT `+opCols+` FROM ops WHERE vault_id=? AND seq=?`, vault, seq))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &o, err
}

func (s *Store) validateOp(o Op) error {
	if o.OpID == "" || len(o.OpID) > 64 {
		return fmt.Errorf("%w: op_id required", ErrBadRequest)
	}
	if !ValidHexID(o.PathID) {
		return fmt.Errorf("%w: path_id must be 64 hex chars", ErrBadRequest)
	}
	if o.BlobID != nil && !ValidHexID(*o.BlobID) {
		return fmt.Errorf("%w: blob_id must be 64 hex chars", ErrBadRequest)
	}
	if len(o.Chunks) > 0 {
		if o.BlobID == nil {
			return fmt.Errorf("%w: a deletion carries no chunks", ErrBadRequest)
		}
		if len(o.Chunks) > MaxChunks {
			return fmt.Errorf("%w: more than %d chunks", ErrBadRequest, MaxChunks)
		}
		for _, c := range o.Chunks {
			if !ValidHexID(c) {
				return fmt.Errorf("%w: chunk ids must be 64 hex chars", ErrBadRequest)
			}
		}
	}
	if len(o.MetaEnc) == 0 {
		return fmt.Errorf("%w: meta_enc required", ErrBadRequest)
	}
	// Real metadata is a few hundred bytes (a path of at most 4 KiB plus
	// numbers). Without a cap a member could store 16 MiB per op and make
	// every changes, snapshot and history page cost limit × 16 MiB.
	if len(o.MetaEnc) > MaxMetaEnc {
		return fmt.Errorf("%w: meta_enc larger than %d bytes", ErrBadRequest, MaxMetaEnc)
	}
	if o.MetaEpoch < 1 || o.BaseSeq < 0 {
		return fmt.Errorf("%w: bad meta_epoch or base_seq", ErrBadRequest)
	}
	if err := metaHeaderMatches(o.MetaEnc, o.MetaEpoch); err != nil {
		return err
	}
	return nil
}

// AppendOps applies a batch with per-op compare-and-swap on the path head.
// Accepted ops are committed even if others in the batch conflict. Returns
// the results in input order and the vault seq after the batch.
func (s *Store) AppendOps(ctx context.Context, vault string, by Actor, ops []Op) ([]OpResult, int64, error) {
	device := by.Device
	results := make([]OpResult, len(ops))
	var finalSeq int64
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		var seq, epoch int64
		if err := tx.QueryRowContext(ctx, `SELECT seq, epoch FROM vaults WHERE id=?`, vault).Scan(&seq, &epoch); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if err := s.actorLiveTx(ctx, tx, vault, by); err != nil {
			return err
		}
		minEpoch, err := s.minEpoch(ctx, tx, vault, epoch)
		if err != nil {
			return err
		}
		for i, o := range ops {
			results[i].OpID = o.OpID
			if err := s.validateOp(o); err != nil {
				results[i].Error = err.Error()
				continue
			}
			if o.MetaEpoch > epoch {
				results[i].Error = "meta_epoch ahead of vault epoch"
				continue
			}
			if o.MetaEpoch < minEpoch {
				// Same floor as for blobs: metadata under a retired epoch would
				// pull min_epoch back and no live device could read it.
				results[i].Error = fmt.Sprintf("meta_epoch %d below the vault's min_epoch %d", o.MetaEpoch, minEpoch)
				continue
			}
			// Idempotent replay.
			var existing, existingAt int64
			err := tx.QueryRowContext(ctx, `SELECT seq, created_at FROM ops WHERE vault_id=? AND op_id=?`, vault, o.OpID).Scan(&existing, &existingAt)
			if err == nil {
				results[i].Seq = existing
				results[i].CreatedAt = existingAt
				continue
			} else if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			// CAS against the head.
			var head sql.NullInt64
			if err := tx.QueryRowContext(ctx, `SELECT seq FROM heads WHERE vault_id=? AND path_id=?`, vault, o.PathID).Scan(&head); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			headSeq := int64(0)
			if head.Valid {
				headSeq = head.Int64
			}
			if headSeq != o.BaseSeq {
				if headSeq == 0 {
					results[i].Error = "base_seq refers to a path with no head"
					continue
				}
				ho, err := scanOp(tx.QueryRowContext(ctx, `SELECT `+opCols+` FROM ops WHERE vault_id=? AND seq=?`, vault, headSeq))
				if err != nil {
					return err
				}
				results[i].Conflict = &ho
				continue
			}
			// Blobs before ops: every chunk of a chunked version, or the one blob.
			if ok, err := contentPresent(ctx, tx, vault, o); err != nil {
				return err
			} else if !ok {
				results[i].Error = "blob not uploaded"
				continue
			}
			seq++
			ts := now()
			if err := insertOp(ctx, tx, vault, seq, device, o, o.BaseSeq, ts); err != nil {
				return err
			}
			results[i].CreatedAt = ts
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO heads(vault_id, path_id, seq) VALUES(?,?,?) ON CONFLICT(vault_id, path_id) DO UPDATE SET seq=excluded.seq`,
				vault, o.PathID, seq); err != nil {
				return err
			}
			results[i].Seq = seq
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vaults SET seq=? WHERE id=?`, seq, vault); err != nil {
			return err
		}
		finalSeq = seq
		return nil
	})
	return results, finalSeq, err
}

func (s *Store) queryOps(ctx context.Context, q string, args ...any) ([]Op, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Op{}
	for rows.Next() {
		o, err := scanOp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) Changes(ctx context.Context, vault string, since int64, limit int) ([]Op, error) {
	return s.queryOps(ctx, `SELECT `+opCols+` FROM ops WHERE vault_id=? AND seq>? ORDER BY seq LIMIT ?`, vault, since, limit)
}

// Snapshot returns the head op of every path, including tombstones, with
// seq > since, at most limit of them in seq order (a page; the caller asks
// again from the last seq it saw).
func (s *Store) Snapshot(ctx context.Context, vault string, since int64, limit int) ([]Op, error) {
	return s.queryOps(ctx, `SELECT `+opCols+` FROM ops WHERE vault_id=? AND seq>? AND seq IN (SELECT seq FROM heads WHERE vault_id=?) ORDER BY seq LIMIT ?`, vault, since, vault, limit)
}

// History returns a path's ops newest first, so a page cut at `limit` keeps
// the head: a client resolving "the current version" from a long history
// must never be handed version 5000 of 5002.
func (s *Store) History(ctx context.Context, vault, pathID string, limit int) ([]Op, error) {
	return s.HistoryBefore(ctx, vault, pathID, 0, limit)
}

// HistoryBefore is History from below seq `before` (0: from the newest), so
// a client can page back through a long history.
func (s *Store) HistoryBefore(ctx context.Context, vault, pathID string, before int64, limit int) ([]Op, error) {
	if before <= 0 {
		before = math.MaxInt64
	}
	return s.queryOps(ctx, `SELECT `+opCols+` FROM ops WHERE vault_id=? AND path_id=? AND seq<? ORDER BY seq DESC LIMIT ?`, vault, pathID, before, limit)
}

func (s *Store) OpsByTime(ctx context.Context, vault string, from, to int64, limit int) ([]Op, error) {
	return s.queryOps(ctx, `SELECT `+opCols+` FROM ops WHERE vault_id=? AND created_at>=? AND created_at<=? ORDER BY seq LIMIT ?`, vault, from, to, limit)
}

func (s *Store) OpsBelowMetaEpoch(ctx context.Context, vault string, epoch int64, limit int) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT seq FROM ops WHERE vault_id=? AND meta_epoch<? ORDER BY seq LIMIT ?`, vault, epoch, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			return nil, err
		}
		out = append(out, seq)
	}
	return out, rows.Err()
}

// PatchMeta replaces an op's encrypted metadata with a higher-epoch version.
func (s *Store) PatchMeta(ctx context.Context, vault string, by Actor, seq int64, metaEnc []byte, metaEpoch int64) error {
	if len(metaEnc) == 0 || len(metaEnc) > MaxMetaEnc {
		return fmt.Errorf("%w: meta_enc required", ErrBadRequest)
	}
	if err := metaHeaderMatches(metaEnc, metaEpoch); err != nil {
		return err
	}
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		if err := s.actorLiveTx(ctx, tx, vault, by); err != nil {
			return err
		}
		var cur, vaultEpoch int64
		if err := tx.QueryRowContext(ctx, `SELECT epoch FROM vaults WHERE id=?`, vault).Scan(&vaultEpoch); err != nil {
			return err
		}
		err := tx.QueryRowContext(ctx, `SELECT meta_epoch FROM ops WHERE vault_id=? AND seq=?`, vault, seq).Scan(&cur)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if metaEpoch <= cur || metaEpoch > vaultEpoch {
			return fmt.Errorf("%w: meta_epoch must be in (%d, %d]", ErrConflict, cur, vaultEpoch)
		}
		_, err = tx.ExecContext(ctx, `UPDATE ops SET meta_enc=?, meta_epoch=? WHERE vault_id=? AND seq=?`, metaEnc, metaEpoch, vault, seq)
		return err
	})
}

// ---------- restore ----------

// Restore re-emits, for every path, the latest op at or before `at` whenever
// it differs from the current head and its blob still exists. It needs no
// keys: metadata and blob references are copied verbatim. Returns the number
// of ops emitted and the paths skipped because their blob was collected.
func (s *Store) Restore(ctx context.Context, vault string, by Actor, at int64) (emitted int, skipped []string, err error) {
	return s.restore(ctx, vault, by, func(*sql.Tx) (string, int64, error) { return `p.created_at<=?`, at, nil })
}

// restore does the work for both kinds of point: `point` returns the
// condition on ops p that means "at or before it", and its argument.
func (s *Store) restore(ctx context.Context, vault string, by Actor, point func(*sql.Tx) (string, int64, error)) (emitted int, skipped []string, err error) {
	device := by.Device
	err = s.writeTx(ctx, func(tx *sql.Tx) error {
		if err := s.actorLiveTx(ctx, tx, vault, by); err != nil {
			return err
		}
		cond, arg, err := point(tx)
		if err != nil {
			return err
		}
		var seq int64
		if err := tx.QueryRowContext(ctx, `SELECT seq FROM vaults WHERE id=?`, vault).Scan(&seq); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx,
			`SELECT o.`+strings.ReplaceAll(opCols, ", ", ", o.")+`, h.seq
			 FROM heads h
			 JOIN ops o ON o.vault_id=h.vault_id AND o.seq = (
			   SELECT MAX(seq) FROM ops p WHERE p.vault_id=h.vault_id AND p.path_id=h.path_id AND `+cond+`)
			 WHERE h.vault_id=? AND o.seq <> h.seq`, arg, vault)
		if err != nil {
			return err
		}
		type pair struct {
			old  Op
			head int64
		}
		var todo []pair
		for rows.Next() {
			var head int64
			o, err := scanOp(rows, &head)
			if err != nil {
				rows.Close()
				return err
			}
			todo = append(todo, pair{o, head})
		}
		rows.Close()
		for _, p := range todo {
			if ok, err := contentPresent(ctx, tx, vault, p.old); err != nil {
				return err
			} else if !ok {
				skipped = append(skipped, p.old.PathID)
				continue
			}
			seq++
			re := p.old
			re.OpID = "restore-" + randomHex(8)
			if err := insertOp(ctx, tx, vault, seq, device, re, p.head, now()); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE heads SET seq=? WHERE vault_id=? AND path_id=?`, seq, vault, p.old.PathID); err != nil {
				return err
			}
			emitted++
		}
		_, err = tx.ExecContext(ctx, `UPDATE vaults SET seq=? WHERE id=?`, seq, vault)
		return err
	})
	return emitted, skipped, err
}

// ---------- GC ----------

// unreferenced is the condition on a row of blobs under which GC may remove
// it: no head, no op created after the cutoff and no checkpoint needs it,
// directly or as a chunk. Takes the cutoff twice. A checkpoint needs, for
// each path, the last op at or before its position.
const unreferenced = `
	NOT EXISTS (SELECT 1 FROM ops o JOIN heads h ON h.vault_id=o.vault_id AND h.seq=o.seq
	            WHERE o.vault_id=blobs.vault_id AND o.blob_id=blobs.blob_id)
	AND NOT EXISTS (SELECT 1 FROM ops o WHERE o.vault_id=blobs.vault_id AND o.blob_id=blobs.blob_id AND o.created_at>?)
	AND NOT EXISTS (SELECT 1 FROM op_chunks c JOIN heads h ON h.vault_id=c.vault_id AND h.seq=c.seq
	                WHERE c.vault_id=blobs.vault_id AND c.blob_id=blobs.blob_id)
	AND NOT EXISTS (SELECT 1 FROM op_chunks c JOIN ops o ON o.vault_id=c.vault_id AND o.seq=c.seq
	                WHERE c.vault_id=blobs.vault_id AND c.blob_id=blobs.blob_id AND o.created_at>?)
	AND NOT EXISTS (SELECT 1 FROM ops o JOIN checkpoints k ON k.vault_id=o.vault_id AND k.seq>=o.seq
	                WHERE o.vault_id=blobs.vault_id AND o.blob_id=blobs.blob_id AND ` + currentAtCheckpoint + `)
	AND NOT EXISTS (SELECT 1 FROM op_chunks c JOIN ops o ON o.vault_id=c.vault_id AND o.seq=c.seq
	                JOIN checkpoints k ON k.vault_id=o.vault_id AND k.seq>=o.seq
	                WHERE c.vault_id=blobs.vault_id AND c.blob_id=blobs.blob_id AND ` + currentAtCheckpoint + `)`

const currentAtCheckpoint = `NOT EXISTS (SELECT 1 FROM ops p WHERE p.vault_id=o.vault_id AND p.path_id=o.path_id AND p.seq>o.seq AND p.seq<=k.seq)`

// DeadBlobs lists blobs that are unreferenced and themselves older than
// cutoff: a blob uploaded moments ago is in the normal upload-then-post
// window and must survive a sweep that overlaps the push.
func (s *Store) DeadBlobs(ctx context.Context, vault string, cutoff int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT blob_id FROM blobs WHERE vault_id=? AND created_at<=? AND `+unreferenced,
		vault, cutoff, cutoff, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// DeleteDeadBlob removes the blob record only if it is still unreferenced at
// the moment of deletion (the DeadBlobs listing was computed outside this
// transaction, and an op may have referenced the blob since). Returns
// whether the record was removed.
func (s *Store) DeleteDeadBlob(ctx context.Context, vault, id string, cutoff int64) (bool, error) {
	var deleted bool
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM blobs WHERE vault_id=? AND blob_id=? AND created_at<=? AND `+unreferenced,
			vault, id, cutoff, cutoff, cutoff)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		deleted = n == 1
		return nil
	})
	return deleted, err
}

func (s *Store) PruneKeybox(ctx context.Context, vault string) error {
	v, err := s.GetVault(ctx, vault)
	if err != nil {
		return err
	}
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM keybox WHERE vault_id=? AND epoch<?`, vault, v.MinEpoch)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM invites WHERE vault_id=? AND (used_at IS NOT NULL OR expires_at<?)`, vault, now())
		return err
	})
}
