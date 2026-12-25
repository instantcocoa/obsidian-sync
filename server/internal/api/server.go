// Package api exposes the obsync HTTP API described in DESIGN.md §4.3.
package api

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"obsync/internal/blobstore"
	"obsync/internal/store"
)

// Blob wire format (DESIGN.md §5.2): 0x01 || epoch(u32 LE) || salt(16) || nonce(12) || ciphertext+tag(≥16)
const (
	blobVersion   = 0x01
	blobHeaderLen = 1 + 4 + 16 + 12
	blobMinLen    = blobHeaderLen + 16
)

type Config struct {
	// PublicURL is the origin the server is reached at by browsers and
	// devices (https://sync.example.com). It names the relying party for the
	// security-key admin page and completes the links the server mints.
	// Empty disables the admin page; the CLI still mints links.
	PublicURL    string
	MaxBlobSize  int64         // bytes
	MaxWait      time.Duration // long-poll cap
	InviteTTL    time.Duration
	ChangesLimit int
	Logger       *slog.Logger
	// Rate limits for unauthenticated routes and failed auth, per client IP.
	// Zero means the default (10/min, burst 20). Negative disables (tests).
	AuthRatePerMinute int
	AuthBurst         int
	// TrustedProxies lists the reverse proxies (CIDRs or addresses) whose
	// X-Forwarded-For is believed, for requests that arrive from them. Empty:
	// the TCP peer is the client. A bad entry makes New panic: a server that
	// silently trusted the wrong thing would be worse than one that did not start.
	TrustedProxies []string
}

type Server struct {
	trusted *trustSet // proxies whose X-Forwarded-For is believed
	cfg     Config
	st      *store.Store
	blobs   *blobstore.FS
	hub     *Hub
	mux     *http.ServeMux
	log     *slog.Logger
	// blobLocks serialises index-update + file-promote per blob so two
	// concurrent uploads at different epochs cannot leave the index and the
	// file disagreeing. Striped to bound memory.
	blobLocks [64]sync.Mutex
	// unauth limits the routes an attacker can hit with no token; authFail
	// limits token guessing (charged only on failure).
	unauth   *limiter
	authFail *limiter
	// admin is the security-key admin page (admin.go); nil when no
	// PublicURL was configured.
	admin *admin
}

// stageSeq distinguishes stage files of uploads that began in the same nanosecond.
var stageSeq atomic.Uint64

func (s *Server) blobLock(id string) *sync.Mutex {
	h := fnv.New32a()
	h.Write([]byte(id))
	return &s.blobLocks[h.Sum32()%uint32(len(s.blobLocks))]
}

// dropOrphan removes a blob index row whose file is missing, under the
// per-blob lock so it cannot cross an upload of the same id.
func (s *Server) dropOrphan(ctx context.Context, vault, id string) {
	lk := s.blobLock(id)
	lk.Lock()
	defer lk.Unlock()
	if s.blobs.Exists(vault, id) {
		return // re-uploaded meanwhile
	}
	if err := s.st.DropOrphanBlob(ctx, vault, id); err != nil {
		s.log.Warn("drop orphan blob row", "vault", vault, "blob", id, "err", err)
	} else {
		s.log.Warn("blob file missing; index row dropped so it can be re-uploaded", "vault", vault, "blob", id)
	}
}

func New(cfg Config, st *store.Store, blobs *blobstore.FS) *Server {
	trusted, err := parseTrust(cfg.TrustedProxies)
	if err != nil {
		panic(err)
	}
	if len(trusted.hosts) > 0 {
		go func() {
			for range time.Tick(30 * time.Second) {
				trusted.names = trusted.refresh(trusted.names)
			}
		}()
	}
	if cfg.MaxBlobSize == 0 {
		cfg.MaxBlobSize = 1 << 30
	}
	if cfg.MaxWait == 0 {
		cfg.MaxWait = 60 * time.Second
	}
	if cfg.InviteTTL == 0 {
		// Links are minted at the moment they are used; an hour loses nothing
		// and shortens how long a leaked one is live.
		cfg.InviteTTL = time.Hour
	}
	if cfg.ChangesLimit == 0 {
		cfg.ChangesLimit = 1000
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	rate, burst := cfg.AuthRatePerMinute, cfg.AuthBurst
	if rate == 0 {
		rate = 10
	}
	if burst == 0 {
		burst = 20
	}
	s := &Server{cfg: cfg, st: st, blobs: blobs, hub: NewHub(), mux: http.NewServeMux(), log: cfg.Logger}
	s.trusted = trusted
	if s.admin, err = newAdmin(cfg.PublicURL); err != nil {
		if !errors.Is(err, errAdminNeedsDomain) {
			panic(err)
		}
		s.log.Warn("admin page off", "reason", err.Error())
	}
	if rate > 0 {
		s.unauth = newLimiter(rate, burst, s.trusted)
		s.authFail = newLimiter(rate, burst, s.trusted)
	}
	s.routes()
	return s
}

func (s *Server) Hub() *Hub { return s.hub }

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	// A human opening the URL in a browser should learn that it is the right
	// one, not get a bare 404.
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("obsync server is running.\n\nPoint the Obsidian plugin at this URL (Settings → obsync → Create a new vault, or paste an invite link).\n"))
	})

	// A vault comes into being when its first device redeems a create link
	// minted by the operator (CLI or admin page, DESIGN.md §5.9). There is no
	// route that creates an empty vault and no admin bearer token.
	m.HandleFunc("POST /v1/create/{t}", s.limited(s.redeemCreate))
	m.HandleFunc("POST /v1/vaults/{v}/invites", s.authority(s.createInvite))
	m.HandleFunc("POST /v1/invites/{t}", s.limited(s.redeemInvite))
	s.adminRoutes()

	m.HandleFunc("GET /v1/vaults/{v}", s.device(s.getVault))
	m.HandleFunc("GET /v1/vaults/{v}/devices", s.device(s.listDevices))
	// A name is the device's proof that it holds the vault keys (its AAD carries
	// the device id and only a key holder can produce it), so setting one needs
	// vault authority: a token-only caller cannot rename itself or wear another
	// device's name.
	m.HandleFunc("PATCH /v1/vaults/{v}/devices/me", s.authority(s.setDeviceName))
	m.HandleFunc("GET /v1/vaults/{v}/keybox", s.device(s.getKeybox))
	m.HandleFunc("POST /v1/vaults/{v}/keybox", s.device(s.putKeybox))
	m.HandleFunc("POST /v1/vaults/{v}/auth", s.device(s.registerAuth))
	m.HandleFunc("POST /v1/vaults/{v}/rotate", s.authority(s.rotate))

	m.HandleFunc("PUT /v1/vaults/{v}/recovery", s.authority(s.setRecovery))
	m.HandleFunc("GET /v1/vaults/{v}/recovery", s.getRecovery) // salt only; unthrottled so a throttled join can retry
	m.HandleFunc("POST /v1/vaults/{v}/recovery/join", s.limited(s.recoveryJoin))

	m.HandleFunc("GET /v1/vaults/{v}/snapshot", s.device(s.snapshot))
	m.HandleFunc("GET /v1/vaults/{v}/changes", s.device(s.changes))
	m.HandleFunc("GET /v1/vaults/{v}/live", s.deviceWith(wsBearer, s.live))

	m.HandleFunc("POST /v1/vaults/{v}/blobs/missing", s.device(s.blobsMissing))
	m.HandleFunc("GET /v1/vaults/{v}/blobs", s.device(s.blobsBelowEpoch))
	m.HandleFunc("PUT /v1/vaults/{v}/blobs/{id}", s.authority(s.putBlob))
	m.HandleFunc("GET /v1/vaults/{v}/blobs/{id}", s.device(s.getBlob))

	m.HandleFunc("POST /v1/vaults/{v}/ops", s.authority(s.postOps))
	m.HandleFunc("GET /v1/vaults/{v}/ops", s.device(s.opsQuery))
	m.HandleFunc("PATCH /v1/vaults/{v}/ops/{seq}/meta", s.authority(s.patchMeta))
	m.HandleFunc("GET /v1/vaults/{v}/history", s.device(s.history))
	m.HandleFunc("GET /v1/vaults/{v}/ops/{seq}", s.device(s.oneOp))
	m.HandleFunc("POST /v1/vaults/{v}/restore", s.authority(s.restore))
	m.HandleFunc("GET /v1/vaults/{v}/checkpoints", s.device(s.listCheckpoints))
	m.HandleFunc("POST /v1/vaults/{v}/checkpoints", s.authority(s.createCheckpoint))
	m.HandleFunc("DELETE /v1/vaults/{v}/checkpoints/{id}", s.authority(s.deleteCheckpoint))
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	adminPath := strings.HasPrefix(r.URL.Path, "/admin")
	if adminPath && s.adminVisible(r) {
		// The admin page is a same-origin browser app with a cookie session:
		// no CORS at all, and a CSP that allows only its own script and
		// stylesheet (served below), inline SVG, and fetches to this origin.
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		s.mux.ServeHTTP(w, r)
		return
	}
	// CORS: Obsidian runs at app://obsidian.md (desktop) and
	// capacitor://localhost (mobile). Device auth is a bearer header, never a
	// cookie, so a wildcard origin is safe.
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Range, X-Blob-Epoch, X-Blob-Replace, X-Obsync-Vault-Auth")
	w.Header().Set("Access-Control-Expose-Headers", "Content-Length, Content-Range, Accept-Ranges, X-Blob-Epoch")
	w.Header().Set("Access-Control-Max-Age", "86400")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if adminPath && !(s.admin != nil && r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/admin/r/")) {
		// To a browser the page does not know, /admin is any other unknown
		// path: same status, same body, same headers (admin.go). The door is
		// the exception, and judges its own token.
		http.NotFound(w, r)
		return
	}
	s.mux.ServeHTTP(w, r)
}

// ---------- auth middleware ----------

type ctxKey int

const deviceKey ctxKey = 1

func contextWithAdmin(r *http.Request, key string) context.Context {
	return context.WithValue(r.Context(), adminKey, key)
}

// bearer reads the Authorization header. Tokens are never accepted in the
// query string: URLs end up in proxy and browser logs.
func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// wsSubprotocol is the subprotocol name a WebSocket client offers alongside
// its token: `new WebSocket(url, ["obsync-bearer", "dv_…"])`. Browser
// WebSocket clients cannot set headers, and the Sec-WebSocket-Protocol
// header, unlike the URL, is not logged by proxies.
const wsSubprotocol = "obsync-bearer"

func wsBearer(r *http.Request) string {
	if t := bearer(r); t != "" {
		return t
	}
	for _, h := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(h, ",") {
			if p = strings.TrimSpace(p); strings.HasPrefix(p, "dv_") {
				return p
			}
		}
	}
	return ""
}

// vaultAuth reads the vault authority token (DESIGN.md §5.8).
func vaultAuth(r *http.Request) string {
	return strings.TrimSpace(r.Header.Get("X-Obsync-Vault-Auth"))
}

// limited applies the unauthenticated-route rate limit.
func (s *Server) limited(next http.HandlerFunc) http.HandlerFunc {
	if s.unauth == nil {
		return next
	}
	return s.unauth.allow(next)
}

// failAuth records a failed credential and rejects, or short-circuits with
// 429 once the client has failed too often.
// clientIP is the address the request is attributed to in the event log:
// the proxy-appended hop under --trust-proxy, else the peer address.
func (s *Server) clientIP(r *http.Request) string {
	if fromTrustedProxy(r, s.trusted.nets()) {
		if ip := proxiedClient(r); ip != "" {
			return ip
		}
	}
	return peerIP(r)
}

// actor is the authenticated device and the authority token it presented,
// for the store to re-check inside the write transaction.
func actor(r *http.Request) store.Actor {
	return store.Actor{Device: dev(r).ID, Auth: vaultAuth(r)}
}

// event writes one security-relevant line: who (device, or the admin
// session's key name, and address), what (name), on which vault, with what
// outcome. Never a token.
func (s *Server) event(r *http.Request, name string, kv ...any) {
	by := "-"
	if d := dev(r); d != nil {
		by = d.ID
	} else if a := adminOf(r); a != "" {
		by = "admin:" + a
	}
	// The invite token is part of the redeem route; the log keeps its prefix only.
	route := r.URL.Path
	if t := r.PathValue("t"); t != "" {
		route = strings.Replace(route, t, t[:min(len(t), 6)]+"…", 1)
	}
	args := append([]any{"event", name, "ip", s.clientIP(r), "vault", r.PathValue("v"), "by", by, "route", r.Method + " " + route}, kv...)
	s.log.Info("security", args...)
}

func (s *Server) failAuth(w http.ResponseWriter, r *http.Request, msg string) {
	if s.authFail != nil && !s.authFail.take(s.authFail.key(r)) {
		s.event(r, "auth.limited")
		w.Header().Set("Retry-After", "60")
		writeErr(w, http.StatusTooManyRequests, "too many failed authentication attempts")
		return
	}
	s.event(r, "auth.failed", "reason", msg)
	writeErr(w, http.StatusUnauthorized, msg)
}

// device authenticates a device token and checks it belongs to {v}.
func (s *Server) device(next http.HandlerFunc) http.HandlerFunc {
	return s.deviceWith(bearer, next)
}

func (s *Server) deviceWith(tok func(*http.Request) string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		d, err := s.st.AuthDevice(r.Context(), tok(r))
		if err != nil {
			s.failAuth(w, r, "invalid or revoked device token")
			return
		}
		if v := r.PathValue("v"); v != "" && v != d.VaultID {
			writeErr(w, http.StatusForbidden, "device does not belong to this vault")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), deviceKey, d)))
	}
}

// authority requires a device token AND the vault authority token, which
// only key holders can derive. Guards everything that can destroy data or
// hand keys to a new party.
func (s *Server) authority(next http.HandlerFunc) http.HandlerFunc {
	return s.device(func(w http.ResponseWriter, r *http.Request) {
		ok, err := s.st.CheckVaultAuth(r.Context(), r.PathValue("v"), vaultAuth(r))
		if err != nil {
			s.fail(w, err)
			return
		}
		if !ok {
			s.failAuth(w, r, "vault authority token required (X-Obsync-Vault-Auth)")
			return
		}
		next(w, r)
	})
}

func dev(r *http.Request) *store.Device {
	d, _ := r.Context().Value(deviceKey).(*store.Device)
	return d
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrBadRequest):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, store.ErrForbidden):
		// The reason travels with the 401: the plugin tells "vault authority
		// changed" (another device rotated while this request was in flight;
		// re-sync and retry) from "device revoked" (leave or re-join) by the
		// body, exactly as it does for the authority middleware's 401.
		writeErr(w, http.StatusUnauthorized, err.Error())
	default:
		s.log.Error("internal error", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func readJSON(r *http.Request, v any, limit int64) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, limit))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// maxListLimit bounds every list-style response so one member cannot make
// the server materialise an unbounded result (negative LIMIT is unlimited
// in SQLite).
const maxListLimit = 5000

func clampLimit(n int64) int {
	if n <= 0 || n > maxListLimit {
		return maxListLimit
	}
	return int(n)
}

func qInt(r *http.Request, key string, def int64) int64 {
	if v := r.URL.Query().Get(key); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return def
}

// ---------- vaults & enrolment ----------

// redeemCreate turns a create link into a new vault with the caller as its
// first device. Unauthenticated (the link is the credential), rate-limited,
// one-time; a used, expired or unknown token is one and the same 401.
func (s *Server) redeemCreate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PubKex  []byte `json:"pub_kex"`
		NameEnc []byte `json:"name_enc"`
	}
	if err := readJSON(r, &body, 1<<16); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body")
		return
	}
	out, err := s.st.RedeemCreateLink(r.Context(), r.PathValue("t"), body.PubKex, body.NameEnc)
	if err != nil {
		s.event(r, "create.redeem.failed")
		s.fail(w, err)
		return
	}
	s.event(r, "vault.created", "vault", out.VaultID, "new_device", out.DeviceID)
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) getVault(w http.ResponseWriter, r *http.Request) {
	v, err := s.st.GetVault(r.Context(), r.PathValue("v"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) createInvite(w http.ResponseWriter, r *http.Request) {
	var body struct {
		KeyboxEnc  []byte `json:"keybox_enc"`
		TTLSeconds int64  `json:"ttl_seconds"`
	}
	if err := readJSON(r, &body, 1<<20); err != nil || len(body.KeyboxEnc) == 0 {
		writeErr(w, http.StatusBadRequest, "keybox_enc required")
		return
	}
	ttl := s.cfg.InviteTTL
	if body.TTLSeconds > 0 && time.Duration(body.TTLSeconds)*time.Second < ttl {
		ttl = time.Duration(body.TTLSeconds) * time.Second
	}
	if _, err := s.st.GetVault(r.Context(), r.PathValue("v")); err != nil {
		s.fail(w, err)
		return
	}
	// Only a member with vault authority gets here: nobody else can add a
	// device to a vault, so nobody can plant a key-less device for the
	// owner's next rotation to wrap keys to (the operator included; there is
	// no admin way into a vault, by design).
	inv, err := s.st.CreateInvite(r.Context(), r.PathValue("v"), actor(r), body.KeyboxEnc, ttl)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.event(r, "invite.created", "ttl_s", int64(ttl.Seconds()))
	writeJSON(w, http.StatusCreated, inv)
}

func (s *Server) redeemInvite(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PubKex  []byte `json:"pub_kex"`
		NameEnc []byte `json:"name_enc"`
	}
	if err := readJSON(r, &body, 1<<16); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body")
		return
	}
	out, err := s.st.RedeemInvite(r.Context(), r.PathValue("t"), body.PubKex, body.NameEnc)
	if err != nil {
		s.event(r, "invite.redeem.failed")
		s.fail(w, err)
		return
	}
	s.event(r, "invite.redeemed", "vault", out.VaultID, "new_device", out.DeviceID)
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) {
	ds, err := s.st.ListDevices(r.Context(), r.PathValue("v"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": ds})
}

func (s *Server) setDeviceName(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NameEnc []byte `json:"name_enc"`
	}
	if err := readJSON(r, &body, 1<<16); err != nil || len(body.NameEnc) == 0 {
		writeErr(w, http.StatusBadRequest, "name_enc required")
		return
	}
	if err := s.st.SetDeviceName(r.Context(), r.PathValue("v"), actor(r), body.NameEnc); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- keybox / rotation / recovery ----------

func (s *Server) getKeybox(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.GetKeybox(r.Context(), r.PathValue("v"), dev(r).ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keybox": rows})
}

func (s *Server) putKeybox(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Keybox []store.KeyboxRow `json:"keybox"`
	}
	if err := readJSON(r, &body, 1<<20); err != nil || len(body.Keybox) == 0 {
		writeErr(w, http.StatusBadRequest, "keybox rows required")
		return
	}
	// Rows for anyone but the caller (a recovery identity the caller just
	// installed) need vault authority, so a token-only member cannot
	// pre-empt the owner's rows in the window after PUT /recovery.
	for _, row := range body.Keybox {
		if row.RecipientID != dev(r).ID {
			ok, err := s.st.CheckVaultAuth(r.Context(), r.PathValue("v"), vaultAuth(r))
			if err != nil {
				s.fail(w, err)
				return
			}
			if !ok {
				s.failAuth(w, r, "vault authority token required for keybox rows addressed to another identity")
				return
			}
			break
		}
	}
	if err := s.st.PutKeybox(r.Context(), r.PathValue("v"), dev(r).ID, body.Keybox); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// registerAuth installs the vault authority hash: by the first device at
// enrolment (idempotent for the matching token, refused once the vault has
// more than one device). A vault that predates §5.8 gets its hash from the
// operator with `obsync vault auth` on the host; there is no HTTP route for it.
func (s *Server) registerAuth(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Auth string `json:"auth"`
	}
	if err := readJSON(r, &body, 1<<12); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body")
		return
	}
	err := s.st.EnsureVaultAuth(r.Context(), r.PathValue("v"), dev(r).ID, body.Auth)
	if errors.Is(err, store.ErrConflict) {
		// A token that does not match the installed one is a wrong guess at
		// the authority token, charged like one: otherwise this route is an
		// unthrottled equality oracle the authority middleware is not.
		s.failAuth(w, r, "vault authority already set")
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.event(r, "auth.installed")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) rotate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Epoch    int64             `json:"epoch"`
		Revoke   []string          `json:"revoke"`
		Keybox   []store.KeyboxRow `json:"keybox"`
		AuthNext string            `json:"auth_next"`
	}
	if err := readJSON(r, &body, 4<<20); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body")
		return
	}
	v := r.PathValue("v")
	if err := s.st.Rotate(r.Context(), v, actor(r), body.Epoch, body.Revoke, body.Keybox, body.AuthNext); err != nil {
		s.fail(w, err)
		return
	}
	vault, err := s.st.GetVault(r.Context(), v)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.hub.Publish(v, vault.Seq, vault.Epoch)
	s.event(r, "keys.rotated", "epoch", body.Epoch, "revoked", len(body.Revoke))
	writeJSON(w, http.StatusOK, vault)
}

func (s *Server) setRecovery(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PubKex      []byte `json:"pub_kex"`
		RecoveryEnc []byte `json:"recovery_enc"`
		Salt        []byte `json:"salt"`
		Auth        string `json:"auth"`
	}
	if err := readJSON(r, &body, 1<<20); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body")
		return
	}
	id, err := s.st.SetRecovery(r.Context(), r.PathValue("v"), actor(r), body.PubKex, body.RecoveryEnc, body.Salt, body.Auth)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.event(r, "recovery.set")
	writeJSON(w, http.StatusCreated, map[string]string{"device_id": id})
}

func (s *Server) getRecovery(w http.ResponseWriter, r *http.Request) {
	// Unauthenticated by design: the joiner has nothing but the URL and the
	// passphrase. Only the KDF salt and the public key are returned; the
	// wrapped private key is released by recovery/join once the derived auth
	// token is presented, so guessing is online and rate-limited there. This
	// read is deliberately not throttled: if it shared the join's bucket, a
	// client retrying after a 429 would spend each refilled token here and
	// never reach the join. The vault id is random 128-bit, so existence is
	// not enumerable.
	info, err := s.st.GetRecovery(r.Context(), r.PathValue("v"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) recoveryJoin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PubKex  []byte `json:"pub_kex"`
		NameEnc []byte `json:"name_enc"`
	}
	if err := readJSON(r, &body, 1<<16); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body")
		return
	}
	out, rows, recoveryEnc, err := s.st.RecoveryJoin(r.Context(), r.PathValue("v"), bearer(r), body.PubKex, body.NameEnc)
	if err != nil {
		s.event(r, "recovery.join.failed")
		s.fail(w, err)
		return
	}
	s.event(r, "recovery.joined", "new_device", out.DeviceID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"device_id": out.DeviceID, "device_token": out.DeviceToken, "vault_id": out.VaultID, "epoch": out.Epoch, "keybox": rows,
		"recovery_enc": recoveryEnc,
	})
}

// ---------- feed ----------

// maxPageChunkIDs bounds the chunk ids one page of ops may carry (64 bytes
// each, so about 2 MiB of them). Pages are counted in ops, and an op's
// chunk list may be 4096 ids long, so without this a member could make
// every page of the feed, the snapshot or a path's history hundreds of
// megabytes for every device to download and parse.
const maxPageChunkIDs = 32768

// capChunkIDs cuts a page so the chunk ids it carries stay within budget,
// always keeping the first op. Reports whether anything was cut.
func capChunkIDs(ops []store.Op) ([]store.Op, bool) {
	n := 0
	for i, o := range ops {
		n += len(o.Chunks)
		if n > maxPageChunkIDs && i > 0 {
			return ops[:i], true
		}
	}
	return ops, false
}

type feedResponse struct {
	Epoch    int64 `json:"epoch"`
	MinEpoch int64 `json:"min_epoch"`
	Cursor   int64 `json:"cursor"`
	// Seq is the vault's head sequence. A client whose cursor is above it
	// knows the server was restored from a backup and reconciles (DESIGN §6.8).
	Seq int64 `json:"seq"`
	// CursorOpID is the op_id at Cursor; the client sends it back as
	// `expect` so a restore that happens to have re-issued the same
	// sequence numbers is still detected. Rewound reports that mismatch.
	CursorOpID string     `json:"cursor_op_id,omitempty"`
	Rewound    bool       `json:"rewound,omitempty"`
	Ops        []store.Op `json:"ops"`
	More       bool       `json:"more"`
	// Roster is a short hash of the live device ids, so a client notices a
	// device joining (or leaving) without a request of its own.
	Roster string `json:"roster,omitempty"`
}

func (s *Server) snapshot(w http.ResponseWriter, r *http.Request) {
	v := r.PathValue("v")
	vault, err := s.st.GetVault(r.Context(), v)
	if err != nil {
		s.fail(w, err)
		return
	}
	// Paged like /changes: a member cannot make one response carry every
	// head of a million-path vault.
	since := qInt(r, "since", 0)
	limit := int(qInt(r, "limit", int64(s.cfg.ChangesLimit)))
	if limit <= 0 || limit > s.cfg.ChangesLimit {
		limit = s.cfg.ChangesLimit
	}
	ops, err := s.st.Snapshot(r.Context(), v, since, limit+1)
	if err != nil {
		s.fail(w, err)
		return
	}
	more := false
	if len(ops) > limit {
		ops = ops[:limit]
		more = true
	}
	if cut, was := capChunkIDs(ops); was {
		ops, more = cut, true
	}
	cursorOp, err := s.st.OpIDAt(r.Context(), v, vault.Seq)
	if err != nil {
		s.fail(w, err)
		return
	}
	roster, _ := s.st.RosterHash(r.Context(), v)
	writeJSON(w, http.StatusOK, feedResponse{Epoch: vault.Epoch, MinEpoch: vault.MinEpoch, Cursor: vault.Seq, Seq: vault.Seq, CursorOpID: cursorOp, Ops: ops, More: more, Roster: roster})
}

func (s *Server) changes(w http.ResponseWriter, r *http.Request) {
	v := r.PathValue("v")
	since := qInt(r, "since", 0)
	expect := r.URL.Query().Get("expect")
	limit := int(qInt(r, "limit", int64(s.cfg.ChangesLimit)))
	if limit <= 0 || limit > s.cfg.ChangesLimit {
		limit = s.cfg.ChangesLimit
	}
	wait := time.Duration(qInt(r, "wait", 0)) * time.Second
	if wait > s.cfg.MaxWait {
		wait = s.cfg.MaxWait
	}
	deadline := time.Now().Add(wait)
	waited := false
	for {
		// Subscribe before querying so a publish between query and wait is not lost.
		ch, unsub := s.hub.Subscribe(v)
		ops, err := s.st.Changes(r.Context(), v, since, limit+1)
		if err != nil {
			unsub()
			s.fail(w, err)
			return
		}
		vault, err := s.st.GetVault(r.Context(), v)
		if err != nil {
			unsub()
			s.fail(w, err)
			return
		}
		if since > 0 && expect != "" {
			// The client names the op it believes sits at its cursor. If the
			// log no longer agrees, the server was restored from a backup:
			// say so instead of feeding ops whose numbers collide with ones
			// the client already applied.
			id, err := s.st.OpIDAt(r.Context(), v, since)
			if err != nil {
				unsub()
				s.fail(w, err)
				return
			}
			if id != expect {
				unsub()
				writeJSON(w, http.StatusOK, feedResponse{Epoch: vault.Epoch, MinEpoch: vault.MinEpoch, Cursor: since, Seq: vault.Seq, Rewound: true, Ops: []store.Op{}})
				return
			}
		}
		remaining := time.Until(deadline)
		if len(ops) > 0 || remaining <= 0 {
			unsub()
			if waited && !s.st.DeviceLive(r.Context(), dev(r).ID) {
				// Revoked while this long-poll was open: deliver nothing.
				writeErr(w, http.StatusUnauthorized, "device revoked")
				return
			}
			more := len(ops) > limit
			if more {
				ops = ops[:limit]
			}
			if cut, was := capChunkIDs(ops); was {
				ops, more = cut, true
			}
			cursor := since
			cursorOp := ""
			if len(ops) > 0 {
				cursor = ops[len(ops)-1].Seq
				cursorOp = ops[len(ops)-1].OpID
			}
			roster, _ := s.st.RosterHash(r.Context(), v)
			writeJSON(w, http.StatusOK, feedResponse{Epoch: vault.Epoch, MinEpoch: vault.MinEpoch, Cursor: cursor, Seq: vault.Seq, CursorOpID: cursorOp, Ops: ops, More: more, Roster: roster})
			return
		}
		t := time.NewTimer(remaining)
		select {
		case <-ch:
		case <-t.C:
		case <-r.Context().Done():
			t.Stop()
			unsub()
			return
		}
		t.Stop()
		unsub()
		waited = true
	}
}

func (s *Server) live(w http.ResponseWriter, r *http.Request) {
	v := r.PathValue("v")
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{"*"}, Subprotocols: []string{wsSubprotocol}})
	if err != nil {
		return
	}
	defer c.CloseNow()
	ctx := r.Context()
	self := dev(r).ID
	ch, unsub := s.hub.Subscribe(v)
	defer unsub()
	// Initial hint so the client knows where the server is.
	vault, err := s.st.GetVault(ctx, v)
	if err != nil {
		return
	}
	if err := wsjson.Write(ctx, c, Hint{Seq: vault.Seq, Epoch: vault.Epoch}); err != nil {
		return
	}
	// Drain client messages so pings/closes are processed.
	go func() {
		for {
			if _, _, err := c.Read(ctx); err != nil {
				return
			}
		}
	}()
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			c.Close(websocket.StatusNormalClosure, "bye")
			return
		case <-ch:
			if !s.st.DeviceLive(ctx, self) {
				// Revoked (a rotation publishes a hint): stop streaming.
				c.Close(websocket.StatusPolicyViolation, "device revoked")
				return
			}
			// Bounded like the heartbeat: a peer that stops reading must not
			// park this handler in a write nothing times out.
			wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := wsjson.Write(wctx, c, s.hub.Current(v))
			cancel()
			if err != nil {
				return
			}
		case <-ping.C:
			if !s.st.DeviceLive(ctx, self) {
				c.Close(websocket.StatusPolicyViolation, "device revoked")
				return
			}
			// A JSON heartbeat rather than a bare ping frame: browser WebSocket
			// clients cannot observe pings, so this lets them detect a dead
			// channel and reconnect.
			pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := wsjson.Write(pctx, c, s.hub.Current(v))
			cancel()
			if err != nil {
				return
			}
		}
	}
}

// ---------- blobs ----------

func (s *Server) blobsMissing(w http.ResponseWriter, r *http.Request) {
	var ids []string
	if err := readJSON(r, &ids, 1<<20); err != nil {
		writeErr(w, http.StatusBadRequest, "expected JSON array of blob ids")
		return
	}
	if len(ids) > maxListLimit {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("at most %d blob ids per request", maxListLimit))
		return
	}
	for _, id := range ids {
		if !store.ValidHexID(id) {
			writeErr(w, http.StatusBadRequest, "bad blob id "+id)
			return
		}
	}
	missing, err := s.st.MissingBlobs(r.Context(), r.PathValue("v"), ids)
	if err != nil {
		s.fail(w, err)
		return
	}
	// The index is not the truth about the bytes: a row whose file is gone
	// must read as missing, or no client ever re-uploads it.
	present := map[string]bool{}
	for _, id := range missing {
		present[id] = false
	}
	for _, id := range ids {
		if _, ok := present[id]; ok {
			continue
		}
		if !s.blobs.Exists(r.PathValue("v"), id) {
			s.dropOrphan(r.Context(), r.PathValue("v"), id)
			missing = append(missing, id)
			present[id] = false
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"missing": missing})
}

func (s *Server) blobsBelowEpoch(w http.ResponseWriter, r *http.Request) {
	epoch := qInt(r, "epoch_lt", 0)
	if epoch <= 0 {
		writeErr(w, http.StatusBadRequest, "epoch_lt required")
		return
	}
	limit := clampLimit(qInt(r, "limit", 500))
	ids, err := s.st.BlobsBelowEpoch(r.Context(), r.PathValue("v"), epoch, limit)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"blob_ids": ids})
}

// parseBlobHeader validates the fixed header and returns the epoch.
func parseBlobHeader(h []byte) (int64, error) {
	if len(h) < blobHeaderLen || h[0] != blobVersion {
		return 0, errors.New("bad blob header")
	}
	return int64(binary.LittleEndian.Uint32(h[1:5])), nil
}

func (s *Server) putBlob(w http.ResponseWriter, r *http.Request) {
	v, id := r.PathValue("v"), r.PathValue("id")
	if !store.ValidHexID(id) {
		writeErr(w, http.StatusBadRequest, "bad blob id")
		return
	}
	vault, err := s.st.GetVault(r.Context(), v)
	if err != nil {
		s.fail(w, err)
		return
	}
	body := http.MaxBytesReader(w, &idleReader{r: r.Body, rc: http.NewResponseController(w)}, s.cfg.MaxBlobSize)
	head := make([]byte, blobHeaderLen)
	if _, err := io.ReadFull(body, head); err != nil {
		writeErr(w, http.StatusBadRequest, "blob too short")
		return
	}
	epoch, err := parseBlobHeader(head)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// A blob under an epoch older than anything the vault still holds would
	// drag min_epoch back down: every device has pruned that key, so nobody
	// could read it, and re-encryption could never finish. Only a member who
	// kept a retired key can produce one; refuse it.
	if epoch < vault.MinEpoch || epoch > vault.Epoch {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("blob epoch %d outside [%d,%d]", epoch, vault.MinEpoch, vault.Epoch))
		return
	}
	// Every upload comes from a key holder (route requires vault authority).
	// Short-circuit when an equal-or-newer epoch is stored, unless the caller
	// asks to replace at the same epoch (repair of an undecryptable blob).
	replace := r.Header.Get("X-Blob-Replace") == "1"
	if cur, err := s.st.GetBlob(r.Context(), v, id); err == nil && (cur.Epoch > epoch || (cur.Epoch == epoch && !replace)) {
		io.Copy(io.Discard, body)
		w.Header().Set("X-Blob-Epoch", strconv.FormatInt(cur.Epoch, 10))
		w.WriteHeader(http.StatusOK)
		return
	}
	// Write to a staging name first; only after the index accepts it do we
	// move it into place, so a concurrent higher-epoch upload can't be
	// clobbered by a lower one.
	// Unique per upload, not just per nanosecond: two uploads of the same id
	// can start in the same tick before either holds the per-blob lock, and
	// a shared stage name would let one upload's bytes be promoted under the
	// other's row. (Stage files are aged by mtime; the time stays last in the name for anything that reads it.)
	stage := id + "-stage-" + strconv.FormatUint(stageSeq.Add(1), 36) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	n, err := s.blobs.Put(v, stage, io.MultiReader(bytes.NewReader(head), body))
	if err != nil {
		s.blobs.Delete(v, stage)
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, http.StatusRequestEntityTooLarge, "blob exceeds max size")
			return
		}
		s.fail(w, err)
		return
	}
	if n < blobMinLen {
		s.blobs.Delete(v, stage)
		writeErr(w, http.StatusBadRequest, "blob too short")
		return
	}
	lk := s.blobLock(id)
	lk.Lock()
	defer lk.Unlock()
	// Order matters across a crash: the file first, the index row after. A
	// row ahead of its file (epoch 2 recorded, epoch-1 bytes on disk) would
	// drop the blob out of the re-encryption listing while every device
	// prunes the only key that reads it; a file ahead of its row is merely
	// re-encrypted again. The decision whether this epoch may land is taken
	// from the index before the rename, under the same lock putBlob and GC
	// share, and the writer's liveness is checked before the bytes replace
	// anything (UpsertBlob re-checks inside its transaction).
	if cur, err := s.st.GetBlob(r.Context(), v, id); err == nil && (cur.Epoch > epoch || (cur.Epoch == epoch && !replace)) {
		s.blobs.Delete(v, stage)
		w.Header().Set("X-Blob-Epoch", strconv.FormatInt(cur.Epoch, 10))
		w.WriteHeader(http.StatusOK)
		return
	}
	if !s.st.DeviceLive(r.Context(), dev(r).ID) {
		s.blobs.Delete(v, stage)
		s.fail(w, fmt.Errorf("%w: device revoked", store.ErrForbidden))
		return
	}
	if live, err := s.st.CheckVaultAuth(r.Context(), v, vaultAuth(r)); err != nil || !live {
		s.blobs.Delete(v, stage)
		s.fail(w, fmt.Errorf("%w: vault authority changed", store.ErrForbidden))
		return
	}
	// The previous bytes stay aside until the row commits: a row write that
	// fails (database busy, device revoked meanwhile) must not leave new
	// bytes under the old description, where a GET would serve them under
	// the old epoch and the old size.
	prev := id + "-prev-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	had, err := s.blobs.Swap(v, stage, id, prev)
	if err != nil {
		s.blobs.Delete(v, stage)
		s.fail(w, err)
		return
	}
	if _, err := s.st.UpsertBlob(r.Context(), v, id, actor(r), epoch, n, replace); err != nil {
		if rerr := s.blobs.Restore(v, prev, id, had); rerr != nil {
			s.log.Error("blob row write failed and the previous file could not be restored", "vault", v, "blob", id, "err", rerr)
		}
		s.fail(w, err)
		return
	}
	if had {
		s.blobs.Delete(v, prev)
	}
	w.Header().Set("X-Blob-Epoch", strconv.FormatInt(epoch, 10))
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) getBlob(w http.ResponseWriter, r *http.Request) {
	v, id := r.PathValue("v"), r.PathValue("id")
	if !store.ValidHexID(id) {
		writeErr(w, http.StatusBadRequest, "bad blob id")
		return
	}
	info, err := s.st.GetBlob(r.Context(), v, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	f, err := s.blobs.Open(v, id)
	if err != nil {
		// Index says present, file is gone (a GC that raced a re-upload, a
		// crash between the two steps). Drop the row so the uploader's next
		// missing check asks for the bytes again instead of trusting us.
		s.dropOrphan(r.Context(), v, id)
		writeErr(w, http.StatusNotFound, "blob data missing")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Blob-Epoch", strconv.FormatInt(info.Epoch, 10))
	w.Header().Set("Cache-Control", "private, max-age=0")
	http.ServeContent(&idleWriter{ResponseWriter: w, rc: http.NewResponseController(w)}, r, id, time.UnixMilli(info.CreatedAt), f)
}

// ---------- ops ----------

func (s *Server) postOps(w http.ResponseWriter, r *http.Request) {
	var ops []store.Op
	if err := readJSON(r, &ops, 16<<20); err != nil {
		writeErr(w, http.StatusBadRequest, "expected JSON array of ops: "+err.Error())
		return
	}
	if len(ops) == 0 || len(ops) > 1000 {
		writeErr(w, http.StatusBadRequest, "1..1000 ops per batch")
		return
	}
	v := r.PathValue("v")
	results, seq, err := s.st.AppendOps(r.Context(), v, actor(r), ops)
	if err != nil {
		s.fail(w, err)
		return
	}
	vault, err := s.st.GetVault(r.Context(), v)
	if err != nil {
		s.fail(w, err)
		return
	}
	accepted := 0
	for _, res := range results {
		if res.Seq > 0 && res.Conflict == nil && res.Error == "" {
			accepted++
		}
	}
	if accepted > 0 {
		s.hub.Publish(v, seq, vault.Epoch)
	}
	writeJSON(w, http.StatusOK, map[string]any{"epoch": vault.Epoch, "cursor": seq, "results": results})
}

func (s *Server) opsQuery(w http.ResponseWriter, r *http.Request) {
	v := r.PathValue("v")
	limit := clampLimit(qInt(r, "limit", 1000))
	if e := qInt(r, "meta_epoch_lt", 0); e > 0 {
		seqs, err := s.st.OpsBelowMetaEpoch(r.Context(), v, e, limit)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"seqs": seqs})
		return
	}
	from := qInt(r, "from", 0)
	to := qInt(r, "to", time.Now().UnixMilli())
	ops, err := s.st.OpsByTime(r.Context(), v, from, to, limit)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ops": ops})
}

func (s *Server) patchMeta(w http.ResponseWriter, r *http.Request) {
	seq, err := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad seq")
		return
	}
	var body struct {
		MetaEnc   []byte `json:"meta_enc"`
		MetaEpoch int64  `json:"meta_epoch"`
	}
	if err := readJSON(r, &body, 1<<20); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body")
		return
	}
	if err := s.st.PatchMeta(r.Context(), r.PathValue("v"), actor(r), seq, body.MetaEnc, body.MetaEpoch); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) history(w http.ResponseWriter, r *http.Request) {
	pid := r.URL.Query().Get("path_id")
	if !store.ValidHexID(pid) {
		writeErr(w, http.StatusBadRequest, "path_id required")
		return
	}
	// Paged newest first: `before` is the lowest seq of the previous page,
	// `more` says whether older versions remain. Chunk lists are left out
	// (`chunked` marks the ops that have one; GET .../ops/{seq} returns one
	// whole), so a page costs at most maxListLimit small rows however long a
	// member makes its lists, and a few such ops cannot push a file's earlier
	// versions out of reach.
	ops, err := s.st.HistoryBefore(r.Context(), r.PathValue("v"), pid, qInt(r, "before", 0), maxListLimit+1)
	if err != nil {
		s.fail(w, err)
		return
	}
	more := len(ops) > maxListLimit
	if more {
		ops = ops[:maxListLimit]
	}
	for i := range ops {
		if len(ops[i].Chunks) > 0 {
			ops[i].Chunks, ops[i].Chunked = nil, true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ops": ops, "more": more})
}

// oneOp returns one op of the vault, chunk list included: what a client
// needs to read a version it found in a history page.
func (s *Server) oneOp(w http.ResponseWriter, r *http.Request) {
	seq, err := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	if err != nil || seq <= 0 {
		writeErr(w, http.StatusBadRequest, "bad seq")
		return
	}
	o, err := s.st.GetOp(r.Context(), r.PathValue("v"), seq)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, o)
}

func (s *Server) restore(w http.ResponseWriter, r *http.Request) {
	var body struct {
		At         int64  `json:"at"`
		Checkpoint string `json:"checkpoint"`
	}
	if err := readJSON(r, &body, 1<<10); err != nil || body.At < 0 || (body.At > 0) == (body.Checkpoint != "") {
		writeErr(w, http.StatusBadRequest, "at (unix ms) or checkpoint (id) required")
		return
	}
	v := r.PathValue("v")
	var n int
	var skipped []string
	var err error
	if body.Checkpoint != "" {
		n, skipped, err = s.st.RestoreCheckpoint(r.Context(), v, actor(r), body.Checkpoint)
	} else {
		n, skipped, err = s.st.Restore(r.Context(), v, actor(r), body.At)
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	vault, err := s.st.GetVault(r.Context(), v)
	if err != nil {
		s.fail(w, err)
		return
	}
	if n > 0 {
		s.hub.Publish(v, vault.Seq, vault.Epoch)
	}
	if skipped == nil {
		skipped = []string{}
	}
	s.event(r, "vault.restored", "emitted", n)
	writeJSON(w, http.StatusOK, map[string]any{"emitted": n, "skipped_path_ids": skipped, "cursor": vault.Seq})
}

// ---------- checkpoints ----------

func (s *Server) listCheckpoints(w http.ResponseWriter, r *http.Request) {
	cs, err := s.st.ListCheckpoints(r.Context(), r.PathValue("v"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"checkpoints": cs})
}

func (s *Server) createCheckpoint(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID      string `json:"id"`
		NameEnc []byte `json:"name_enc"`
	}
	if err := readJSON(r, &body, 1<<16); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body")
		return
	}
	c, err := s.st.CreateCheckpoint(r.Context(), r.PathValue("v"), actor(r), body.ID, body.NameEnc)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.event(r, "checkpoint.created", "seq", c.Seq)
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) deleteCheckpoint(w http.ResponseWriter, r *http.Request) {
	if err := s.st.DeleteCheckpoint(r.Context(), r.PathValue("v"), actor(r), r.PathValue("id")); err != nil {
		s.fail(w, err)
		return
	}
	s.event(r, "checkpoint.deleted")
	w.WriteHeader(http.StatusNoContent)
}

// ---------- GC ----------

// GC removes blobs no head, no op newer than retention and no checkpoint
// references, for every vault. Returns the count removed.
func (s *Server) GC(ctx context.Context, retention time.Duration) (int, error) {
	vaults, err := s.st.ListVaults(ctx)
	if err != nil {
		return 0, err
	}
	cutoff := time.Now().Add(-retention).UnixMilli()
	removed := 0
	for _, v := range vaults {
		dead, err := s.st.DeadBlobs(ctx, v.ID, cutoff)
		if err != nil {
			return removed, err
		}
		for _, id := range dead {
			// Row and file go under the same per-blob lock putBlob holds for
			// index-update + promote, so a re-upload cannot land between them
			// and lose its file to this delete.
			lk := s.blobLock(id)
			lk.Lock()
			gone, err := s.st.DeleteDeadBlob(ctx, v.ID, id, cutoff)
			if err == nil && gone {
				if derr := s.blobs.Delete(v.ID, id); derr != nil {
					s.log.Warn("gc: delete blob file", "vault", v.ID, "blob", id, "err", derr)
				}
				removed++
			}
			lk.Unlock()
			if err != nil {
				return removed, err
			}
		}
		// Files with no index row (a crash between the rename and the row,
		// or GC's own crash between row and file in the other direction) are
		// invisible to every client; after an hour nothing legitimate is
		// still between those two steps.
		if ids, err := s.blobs.Orphans(v.ID, time.Hour); err != nil {
			s.log.Warn("gc: list orphan files", "vault", v.ID, "err", err)
		} else {
			for _, o := range ids {
				lk := s.blobLock(o.ID)
				lk.Lock()
				if _, err := s.st.GetBlob(ctx, v.ID, o.ID); errors.Is(err, store.ErrNotFound) {
					if derr := s.blobs.DeletePath(o.Path); derr == nil {
						removed++
					}
				}
				lk.Unlock()
			}
		}
		if n, err := s.blobs.SweepStale(v.ID, time.Hour); err != nil {
			s.log.Warn("gc: sweep stale uploads", "vault", v.ID, "err", err)
		} else if n > 0 {
			s.log.Info("gc: removed abandoned upload files", "vault", v.ID, "n", n)
		}
		if err := s.st.PruneKeybox(ctx, v.ID); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

// blobIdle is how long a blob transfer may stall before the connection is
// dropped. The server's 15-minute request deadline suits every other route;
// a large blob on a slow link needs "progress keeps the connection alive".
const blobIdle = 2 * time.Minute

// idleReader extends the read deadline on every read of a blob body.
type idleReader struct {
	r  io.ReadCloser
	rc *http.ResponseController
}

func (b *idleReader) Read(p []byte) (int, error) {
	_ = b.rc.SetReadDeadline(time.Now().Add(blobIdle))
	return b.r.Read(p)
}

func (b *idleReader) Close() error { return b.r.Close() }

// idleWriter extends the write deadline on every write of a blob download.
type idleWriter struct {
	http.ResponseWriter
	rc *http.ResponseController
}

func (b *idleWriter) Write(p []byte) (int, error) {
	_ = b.rc.SetWriteDeadline(time.Now().Add(blobIdle))
	return b.ResponseWriter.Write(p)
}
