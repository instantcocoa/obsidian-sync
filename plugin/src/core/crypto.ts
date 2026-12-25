/**
 * All cryptography for obsync. Every primitive is WebCrypto so this runs
 * unchanged in Electron, iOS WKWebView, Android WebView, and Node 20+.
 *
 * Formats are the ones in DESIGN.md §5. They are the contract between the
 * plugin and any future second implementation, so every byte is spelled out
 * here and pinned by test/vectors.json.
 *
 *   K_id       identity key, 32 bytes, never rotated
 *     K_blobid = HKDF(K_id, salt="", info="obsync/blob-id/v1")
 *     K_pathid = HKDF(K_id, salt="", info="obsync/path-id/v1")
 *   K_e        content key for epoch e, 32 bytes
 *     K_meta,e = HKDF(K_e, salt="", info="obsync/meta/v1")
 *     K_blob   = HKDF(K_e, salt=salt16, info="obsync/blob/v1")   per blob
 *
 *   blob_id  = HMAC-SHA-256(K_blobid, plaintext)                      (hex)
 *   path_id  = HMAC-SHA-256(K_pathid, NFC(path))                      (hex)
 *   blob     = 0x01 ‖ epoch u32LE ‖ salt16 ‖ nonce12
 *              ‖ AES-256-GCM(K_blob, body, aad = "blob" ‖ blob_id ‖ epoch u32LE)
 *     body   = flags u8 ‖ [len u32LE if padded] ‖ plaintext' ‖ [zero pad]
 *     flags  bit0: plaintext' is deflate-raw compressed; bit1: padded to 4 KiB
 *   meta_enc = epoch u32LE ‖ nonce12 ‖ AES-256-GCM(K_meta, JSON, aad = "meta" ‖ path_id ‖ epoch u32LE)
 *   name_enc = epoch u32LE ‖ nonce12 ‖ AES-256-GCM(K_meta, utf8(name), aad = "name")
 *   wrapped  = eph_pub65 ‖ nonce12 ‖ AES-256-GCM(HKDF(ECDH(eph, pub_kex), "", "obsync/wrap/v1"), K_e ‖ K_id,
 *                                                aad = vault_id ‖ epoch u32LE ‖ recipient_id)
 *              Every row carries the identity key too, so a device that joins
 *              through the recovery identity (which holds no invite) gets it.
 *   invite   = nonce12 ‖ AES-256-GCM(I, JSON{k_id, epochs}, aad = "invite")
 *   recovery = 0x01 ‖ salt16 ‖ nonce12 ‖ AES-256-GCM(K_wrap, pkcs8(priv_kex), aad = "recovery")
 *     PBKDF2-SHA-256(NFC(passphrase), salt16, 600000) → 64 bytes: K_wrap ‖ auth
 *     auth token = "rc_" ‖ base64url(auth)
 */

import {
  b64url,
  bytesEqual,
  concat,
  fromB64url,
  fromHex,
  fromUtf8,
  hex,
  randomBytes,
  readU32le,
  u32le,
  utf8,
} from "./encoding";

const subtle = crypto.subtle;

/**
 * TypeScript 5.9 types WebCrypto inputs as ArrayBuffer-backed views. Every
 * array we hand it is ArrayBuffer-backed in practice (TextEncoder, new
 * Uint8Array, subarray of those); this cast only satisfies the checker.
 */
const B = (b: Uint8Array): Uint8Array<ArrayBuffer> => b as Uint8Array<ArrayBuffer>;

export const BLOB_VERSION = 0x01;
export const BLOB_HEADER_LEN = 1 + 4 + 16 + 12;
export const PAD_BLOCK = 4096;
/** Encrypted metadata is padded to this many bytes so its length does not give away the path's. */
export const META_PAD = 256;
/** Largest plaintext decryptBlob will ever produce: the default server's MaxBlobSize. */
export const MAX_PLAIN = 1 << 30;
export const PBKDF2_ITERATIONS = 600_000;
/**
 * The recovery passphrase alone opens the vault to whoever holds the
 * server's database, and it is used once per recovery, so it can afford
 * more work than a PIN typed at every unlock: a few seconds on a phone.
 */
export const RECOVERY_ITERATIONS = 2_000_000;
/** What versions before 0.1.3 used for the recovery passphrase; a join tries it second. */
export const LEGACY_RECOVERY_ITERATIONS = 600_000;

const INFO_BLOBID = utf8("obsync/blob-id/v1");
const INFO_PATHID = utf8("obsync/path-id/v1");
const INFO_CDC = utf8("obsync/cdc/v1");
const INFO_META = utf8("obsync/meta/v1");
const INFO_BLOB = utf8("obsync/blob/v1");
const INFO_WRAP = utf8("obsync/wrap/v1");
const INFO_AUTH = utf8("obsync/auth/v1");
const INFO_NAME = utf8("obsync/name/v1");

/** Source of randomness; tests inject a deterministic one to pin vectors. */
export type Rng = (n: number) => Uint8Array;
export const defaultRng: Rng = randomBytes;

// ---------- primitives ----------

/** AAD for a device name: "name" ‖ the device id the row belongs to. */
function nameAad(deviceId: string): Uint8Array {
  return concat(utf8("name"), utf8(deviceId));
}

/** AAD for a checkpoint's name. A distinct prefix, so neither kind of name can stand in for the other. */
function checkpointAad(id: string): Uint8Array {
  return concat(utf8("checkpoint"), utf8(id));
}

async function hkdf(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, len = 32): Promise<Uint8Array> {
  const key = await subtle.importKey("raw", B(ikm), "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: B(salt), info: B(info) }, key, len * 8));
}

async function hmacKey(raw: Uint8Array): Promise<CryptoKey> {
  return subtle.importKey("raw", B(raw), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}

async function hmac(key: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle.sign("HMAC", key, B(data)));
}

async function aesKey(raw: Uint8Array): Promise<CryptoKey> {
  return subtle.importKey("raw", B(raw), "AES-GCM", false, ["encrypt", "decrypt"]);
}

async function gcmEncrypt(key: CryptoKey, nonce: Uint8Array, aad: Uint8Array, pt: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: B(nonce), additionalData: B(aad) }, key, B(pt)));
}

async function gcmDecrypt(key: CryptoKey, nonce: Uint8Array, aad: Uint8Array, ct: Uint8Array): Promise<Uint8Array> {
  try {
    return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: B(nonce), additionalData: B(aad) }, key, B(ct)));
  } catch {
    throw new CryptoError("authentication failed");
  }
}

/**
 * `kind` says whom the failure is about. "defect": the bytes themselves are
 * wrong for any key holder (authentication failed, id mismatch, bad header,
 * malformed compressed body, over the admitted size); re-encryption may
 * replace such a blob with a placeholder. "environment": this device cannot
 * read bytes another device may well read (no key for the epoch yet, no
 * DecompressionStream in this WebView); nothing may be replaced on that
 * evidence.
 */
export class CryptoError extends Error {
  constructor(
    message: string,
    public readonly kind: "defect" | "environment" = "defect",
  ) {
    super(message);
  }
}

// ---------- keyring ----------

/** Everything a device needs to read and write the vault. */
export interface Keyring {
  kId: Uint8Array;
  /** epoch → content key. Only epochs ≥ the vault's min_epoch are needed. */
  epochs: Map<number, Uint8Array>;
  /** Epoch to encrypt new data with (the vault's current epoch). */
  current: number;
}

export function newKeyring(): Keyring {
  return { kId: randomBytes(32), epochs: new Map([[1, randomBytes(32)]]), current: 1 };
}

/** Serialisable form for plugin data / invite payloads. */
export interface KeyringJSON {
  k_id: string; // hex
  epochs: Record<string, string>; // epoch → hex
  current: number;
}

export function keyringToJSON(k: Keyring): KeyringJSON {
  const epochs: Record<string, string> = {};
  for (const [e, key] of k.epochs) epochs[String(e)] = hex(key);
  return { k_id: hex(k.kId), epochs, current: k.current };
}

export function keyringFromJSON(j: KeyringJSON): Keyring {
  const epochs = new Map<number, Uint8Array>();
  for (const [e, h] of Object.entries(j.epochs)) epochs.set(Number(e), fromHex(h));
  return { kId: fromHex(j.k_id), epochs, current: j.current };
}

/**
 * Derived keys are cached per keyring instance because HKDF/importKey are
 * not free and a sync touches thousands of IDs.
 */
export class VaultCrypto {
  private blobIdKey?: Promise<CryptoKey>;
  private pathIdKey?: Promise<CryptoKey>;
  private metaKeys = new Map<number, Promise<CryptoKey>>();

  constructor(public readonly keyring: Keyring) {}

  /** Adopt a newly learned epoch key (after a rotation). */
  addEpoch(epoch: number, key: Uint8Array): void {
    this.keyring.epochs.set(epoch, key);
    if (epoch > this.keyring.current) this.keyring.current = epoch;
  }

  /** Forget keys below min_epoch once the server reports nothing uses them. */
  pruneBelow(minEpoch: number): void {
    for (const e of [...this.keyring.epochs.keys()]) {
      if (e < minEpoch) {
        this.keyring.epochs.delete(e);
        this.metaKeys.delete(e);
      }
    }
  }

  private epochKey(epoch: number): Uint8Array {
    const k = this.keyring.epochs.get(epoch);
    if (!k) throw new CryptoError(`no key for epoch ${epoch}`, "environment");
    return k;
  }

  private metaKey(epoch: number): Promise<CryptoKey> {
    let p = this.metaKeys.get(epoch);
    if (!p) {
      p = hkdf(this.epochKey(epoch), new Uint8Array(0), INFO_META).then(aesKey);
      this.metaKeys.set(epoch, p);
    }
    return p;
  }

  // ----- identifiers -----

  /**
   * Vault authority token for an epoch (DESIGN.md §5.8): "va_" + b64url of
   * HKDF(K_e, "obsync/auth/v1"). Presented on destructive routes so that a
   * device token alone (without keys) cannot rotate, replace ciphertext,
   * reinstall recovery or mint invites. One-way: the server learns nothing
   * about K_e from it.
   */
  async authToken(epoch = this.keyring.current): Promise<string> {
    return authTokenFor(this.epochKey(epoch));
  }

  async blobId(plaintext: Uint8Array): Promise<string> {
    this.blobIdKey ??= hkdf(this.keyring.kId, new Uint8Array(0), INFO_BLOBID).then(hmacKey);
    return hex(await hmac(await this.blobIdKey, plaintext));
  }

  private cdcSeedP?: Promise<Uint8Array>;
  /** 1024 bytes for the chunker's gear table (chunks.ts): keyed, so chunk boundaries of a known file are not predictable. */
  cdcSeed(): Promise<Uint8Array> {
    return (this.cdcSeedP ??= hkdf(this.keyring.kId, new Uint8Array(0), INFO_CDC, 1024));
  }

  async pathId(path: string): Promise<string> {
    this.pathIdKey ??= hkdf(this.keyring.kId, new Uint8Array(0), INFO_PATHID).then(hmacKey);
    return hex(await hmac(await this.pathIdKey, utf8(path.normalize("NFC"))));
  }

  // ----- blobs -----

  async encryptBlob(
    blobId: string,
    plaintext: Uint8Array,
    opts: { compress?: boolean; pad?: boolean; epoch?: number; rng?: Rng } = {},
  ): Promise<Uint8Array> {
    const epoch = opts.epoch ?? this.keyring.current;
    const rng = opts.rng ?? defaultRng;
    let flags = 0;
    let body = plaintext;
    if (opts.compress) {
      const c = await deflate(body);
      // Only keep compression when it actually helps.
      if (c && c.length < body.length) {
        body = c;
        flags |= 1;
      }
    }
    let bodyFull: Uint8Array;
    if (opts.pad) {
      flags |= 2;
      const raw = 1 + 4 + body.length;
      const padded = Math.ceil(raw / PAD_BLOCK) * PAD_BLOCK;
      bodyFull = new Uint8Array(padded);
      bodyFull[0] = flags;
      bodyFull.set(u32le(body.length), 1);
      bodyFull.set(body, 5);
    } else {
      bodyFull = concat(new Uint8Array([flags]), body);
    }
    const salt = rng(16);
    const nonce = rng(12);
    const key = await aesKey(await hkdf(this.epochKey(epoch), salt, INFO_BLOB));
    const aad = concat(utf8("blob"), fromHex(blobId), u32le(epoch));
    const ct = await gcmEncrypt(key, nonce, aad, bodyFull);
    return concat(new Uint8Array([BLOB_VERSION]), u32le(epoch), salt, nonce, ct);
  }

  /** Decrypts and verifies that the plaintext really has the claimed blob_id. */
  /**
   * `maxPlain` bounds the plaintext this call will produce: callers that
   * hold the op's authenticated metadata pass `meta.size`, so a compressed
   * body that inflates past it is abandoned mid-stream instead of filling
   * memory (deflate reaches 1000:1 on zeros; a member could post one such
   * op and crash every device at every launch). Without it the bound is
   * MAX_PLAIN, the largest blob a default server stores.
   */
  async decryptBlob(blobId: string, blob: Uint8Array, opts: { maxPlain?: number } = {}): Promise<Uint8Array> {
    return (await this.decryptBlobInfo(blobId, blob, opts)).plaintext;
  }

  /** decryptBlob plus how the body was stored, so re-encryption can keep the same compression and padding. */
  async decryptBlobInfo(blobId: string, blob: Uint8Array, opts: { maxPlain?: number } = {}): Promise<{ plaintext: Uint8Array; compressed: boolean; padded: boolean }> {
    const limit = Math.min(opts.maxPlain ?? MAX_PLAIN, MAX_PLAIN);
    if (blob.length < BLOB_HEADER_LEN + 16 || blob[0] !== BLOB_VERSION) throw new CryptoError("bad blob header");
    const epoch = readU32le(blob, 1);
    const salt = blob.subarray(5, 21);
    const nonce = blob.subarray(21, 33);
    const ct = blob.subarray(33);
    const key = await aesKey(await hkdf(this.epochKey(epoch), salt, INFO_BLOB));
    const aad = concat(utf8("blob"), fromHex(blobId), u32le(epoch));
    const bodyFull = await gcmDecrypt(key, nonce, aad, ct);
    // Shape guards: the body authenticated, but a member can author any
    // shape; a short or inconsistent one is a defect of the blob, never an
    // exception that escapes as something else.
    if (bodyFull.length < 1) throw new CryptoError("bad blob body: empty");
    const flags = bodyFull[0];
    let body: Uint8Array;
    if (flags & 2) {
      if (bodyFull.length < 5) throw new CryptoError("bad blob body: padded flag without a length");
      const len = readU32le(bodyFull, 1);
      if (5 + len > bodyFull.length) throw new CryptoError(`bad blob body: declared length ${len} exceeds the body`);
      body = bodyFull.subarray(5, 5 + len);
    } else {
      body = bodyFull.subarray(1);
    }
    const plaintext = flags & 1 ? await inflate(body, limit) : body;
    // Size before identity: the HMAC over a plaintext larger than the
    // metadata admits is work for nothing (and the limit is the cheap check).
    if (plaintext.length > limit) throw new CryptoError(`blob ${blobId} is ${plaintext.length} bytes, more than the ${limit} its metadata allows`);
    // Belt and braces: AEAD already bound the id, but a buggy writer could
    // have mislabelled the content. Never trust a mismatched blob.
    if ((await this.blobId(plaintext)) !== blobId) throw new CryptoError("blob_id mismatch after decrypt");
    return { plaintext, compressed: (flags & 1) !== 0, padded: (flags & 2) !== 0 };
  }

  static blobEpoch(blob: Uint8Array): number {
    return readU32le(blob, 1);
  }

  // ----- metadata -----

  async encryptMeta(pathId: string, meta: FileMeta, opts: { epoch?: number; rng?: Rng } = {}): Promise<Uint8Array> {
    const epoch = opts.epoch ?? this.keyring.current;
    const nonce = (opts.rng ?? defaultRng)(12);
    const aad = concat(utf8("meta"), fromHex(pathId), u32le(epoch));
    // Padded to a 256-byte multiple with trailing spaces (JSON.parse ignores
    // them): the metadata's length otherwise reveals each path's exact
    // length to whoever holds the server's disk.
    const json = utf8(JSON.stringify(meta));
    const pad = (META_PAD - (json.length % META_PAD)) % META_PAD;
    const padded = pad ? concat(json, new Uint8Array(pad).fill(0x20)) : json;
    const ct = await gcmEncrypt(await this.metaKey(epoch), nonce, aad, padded);
    return concat(u32le(epoch), nonce, ct);
  }

  async decryptMeta(pathId: string, metaEnc: Uint8Array): Promise<FileMeta> {
    if (metaEnc.length < 16 + 16) throw new CryptoError("bad meta");
    const epoch = readU32le(metaEnc, 0);
    const nonce = metaEnc.subarray(4, 16);
    const aad = concat(utf8("meta"), fromHex(pathId), u32le(epoch));
    const pt = await gcmDecrypt(await this.metaKey(epoch), nonce, aad, metaEnc.subarray(16));
    let m: FileMeta;
    try {
      m = JSON.parse(fromUtf8(pt)) as FileMeta;
    } catch {
      throw new CryptoError("bad meta json: not JSON");
    }
    // `null`, a number, an array: authenticated, but not metadata.
    if (m === null || typeof m !== "object" || Array.isArray(m) || typeof m.path !== "string") throw new CryptoError("bad meta json");
    // Numbers come from another device; a garbage mtime must not make
    // every device's write throw forever (member DoS). 0 means "now".
    if (typeof m.mtime !== "number" || !Number.isFinite(m.mtime) || m.mtime < 0 || m.mtime > 4_102_444_800_000) m.mtime = 0;
    if (typeof m.size !== "number" || !Number.isFinite(m.size) || m.size < 0) m.size = 0;
    return m;
  }

  static metaEpoch(metaEnc: Uint8Array): number {
    return readU32le(metaEnc, 0);
  }

  /**
   * Device names are encrypted under a key derived from the identity key
   * (epoch field 0), not the epoch key: a device can only set its own name,
   * so a name written under epoch 1 would become unreadable to everyone
   * once epoch 1 is pruned after a rotation. The identity key never
   * rotates, and a removed device loses roster access with its token, so
   * nothing is given up. Epoch values ≥ 1 are read for rows written by
   * older versions.
   *
   * The device id is in the AAD: a name authenticates as *this* device's,
   * so a token-only caller cannot copy another device's name onto its own
   * row, and a row whose name does not verify is one that never proved it
   * held the keys (rotation refuses to wrap to it, see admin.rotate).
   */
  async encryptName(name: string, deviceId: string, opts: { rng?: Rng } = {}): Promise<Uint8Array> {
    const nonce = (opts.rng ?? defaultRng)(12);
    const ct = await gcmEncrypt(await this.nameKey(), nonce, nameAad(deviceId), utf8(name));
    return concat(u32le(0), nonce, ct);
  }

  /**
   * The device's name, or null when the row does not authenticate as
   * `deviceId`'s own: name key, epoch field 0, and the device id in the AAD.
   * This is what rotation trusts as proof that the device holds the keys,
   * so the two older row formats (see `legacyName`) are not accepted here:
   * neither binds the id, so the server could copy one onto a planted device.
   */
  async verifyName(nameEnc: Uint8Array, deviceId: string): Promise<string | null> {
    if (nameEnc.length < 16 + 16 || readU32le(nameEnc, 0) !== 0) return null;
    try {
      return fromUtf8(await gcmDecrypt(await this.nameKey(), nameEnc.subarray(4, 16), nameAad(deviceId), nameEnc.subarray(16)));
    } catch {
      return null;
    }
  }

  /**
   * For display: the verified name, else the name as a 0.1.0 row spells it
   * (name key, no device id in the AAD), else "(unreadable name)". A 0.1.0
   * row is readable but is NOT proof of keys: without the id in its AAD the
   * server could copy it onto a planted device, so `verifyName` (what
   * rotation trusts) keeps refusing it. Every 0.1.1+ device rewrites its own
   * row at start (`ensureOwnName`), so such rows disappear on upgrade.
   */
  async decryptName(nameEnc: Uint8Array, deviceId: string): Promise<string> {
    const v = await this.verifyName(nameEnc, deviceId);
    if (v !== null) return v;
    return (await this.legacyName(nameEnc)) ?? "(unreadable name)";
  }

  /**
   * The name an old-format row carries, or null. Readable, not proof. Two
   * formats: 0.1.0 (name key, epoch field 0, AAD "name") and versions before
   * the name key (epoch key named in the header, AAD "name"), the latter only
   * while that epoch's key is still held.
   */
  async legacyName(nameEnc: Uint8Array): Promise<string | null> {
    if (nameEnc.length < 16 + 16) return null;
    const epoch = readU32le(nameEnc, 0);
    const nonce = nameEnc.subarray(4, 16);
    const ct = nameEnc.subarray(16);
    try {
      if (epoch === 0) return fromUtf8(await gcmDecrypt(await this.nameKey(), nonce, utf8("name"), ct));
      return fromUtf8(await gcmDecrypt(await this.metaKey(epoch), nonce, utf8("name"), ct));
    } catch {
      return null;
    }
  }

  /** A checkpoint's name, bound to its id. Name key, so it outlives key rotations. */
  async encryptCheckpointName(name: string, id: string, opts: { rng?: Rng } = {}): Promise<Uint8Array> {
    const nonce = (opts.rng ?? defaultRng)(12);
    return concat(u32le(0), nonce, await gcmEncrypt(await this.nameKey(), nonce, checkpointAad(id), utf8(name)));
  }

  /** The name, or null when no key holder gave this checkpoint that name. */
  async decryptCheckpointName(nameEnc: Uint8Array, id: string): Promise<string | null> {
    if (nameEnc.length < 16 + 16 || readU32le(nameEnc, 0) !== 0) return null;
    try {
      return fromUtf8(await gcmDecrypt(await this.nameKey(), nameEnc.subarray(4, 16), checkpointAad(id), nameEnc.subarray(16)));
    } catch {
      return null;
    }
  }

  private nameKeyP?: Promise<CryptoKey>;
  private nameKey(): Promise<CryptoKey> {
    this.nameKeyP ??= hkdf(this.keyring.kId, new Uint8Array(0), INFO_NAME).then(aesKey);
    return this.nameKeyP;
  }
}

/** Plaintext metadata carried inside meta_enc. `path` uses $CONFIG for the config dir. */
export interface FileMeta {
  path: string;
  mtime: number;
  size: number;
  flags?: number;
  /**
   * The blob this metadata describes (null for a delete). The op row that
   * carries meta_enc and blob_id side by side is not authenticated, so a
   * server could re-point an op at another stored blob; the applier refuses
   * an op whose meta names a different blob. Absent on rows from older
   * versions, which are accepted.
   */
  blob?: string | null;
}

// ---------- device keypair (ECDH P-256) ----------

export interface DeviceKeypair {
  /** 65-byte uncompressed SEC1 point, what the server stores as pub_kex. */
  pub: Uint8Array;
  /** JWK private key, for persistence in plugin data. */
  privJwk: JsonWebKey;
}

export async function generateKeypair(): Promise<DeviceKeypair> {
  const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  return {
    pub: new Uint8Array(await subtle.exportKey("raw", kp.publicKey)),
    privJwk: await subtle.exportKey("jwk", kp.privateKey),
  };
}

async function importPriv(jwk: JsonWebKey): Promise<CryptoKey> {
  return subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
}

async function importPub(raw: Uint8Array): Promise<CryptoKey> {
  return subtle.importKey("raw", B(raw), { name: "ECDH", namedCurve: "P-256" }, false, []);
}

function wrapAad(vaultId: string, epoch: number, recipientId: string): Uint8Array {
  return concat(utf8(vaultId), u32le(epoch), utf8(recipientId));
}

/** ECIES: wrap an epoch key plus the identity key to a recipient's public key (keybox row). */
export async function wrapEpochKey(
  recipientPub: Uint8Array,
  vaultId: string,
  epoch: number,
  recipientId: string,
  epochKey: Uint8Array,
  kId: Uint8Array,
  rng: Rng = defaultRng,
): Promise<Uint8Array> {
  if (epochKey.length !== 32 || kId.length !== 32) throw new CryptoError("keys must be 32 bytes");
  const eph = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const ephPub = new Uint8Array(await subtle.exportKey("raw", eph.publicKey));
  const shared = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: await importPub(recipientPub) }, eph.privateKey, 256));
  const key = await aesKey(await hkdf(shared, new Uint8Array(0), INFO_WRAP));
  const nonce = rng(12);
  const ct = await gcmEncrypt(key, nonce, wrapAad(vaultId, epoch, recipientId), concat(epochKey, kId));
  return concat(ephPub, nonce, ct);
}

export async function unwrapEpochKey(
  privJwk: JsonWebKey,
  vaultId: string,
  epoch: number,
  recipientId: string,
  wrapped: Uint8Array,
): Promise<{ epochKey: Uint8Array; kId: Uint8Array }> {
  if (wrapped.length < 65 + 12 + 16) throw new CryptoError("bad wrapped key");
  const ephPub = wrapped.subarray(0, 65);
  const nonce = wrapped.subarray(65, 77);
  const shared = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: await importPub(ephPub) }, await importPriv(privJwk), 256));
  const key = await aesKey(await hkdf(shared, new Uint8Array(0), INFO_WRAP));
  const k = await gcmDecrypt(key, nonce, wrapAad(vaultId, epoch, recipientId), wrapped.subarray(77));
  if (k.length !== 64) throw new CryptoError("bad wrapped payload length");
  return { epochKey: k.subarray(0, 32), kId: k.subarray(32, 64) };
}

// ---------- invites ----------

/** The invite key I travels in the link fragment; the keybox travels via the server. */
export async function encryptInviteKeybox(inviteKey: Uint8Array, keyring: Keyring, rng: Rng = defaultRng): Promise<Uint8Array> {
  const nonce = rng(12);
  const ct = await gcmEncrypt(await aesKey(inviteKey), nonce, utf8("invite"), utf8(JSON.stringify(keyringToJSON(keyring))));
  return concat(nonce, ct);
}

export async function decryptInviteKeybox(inviteKey: Uint8Array, enc: Uint8Array): Promise<Keyring> {
  if (enc.length < 12 + 16) throw new CryptoError("bad invite keybox");
  const pt = await gcmDecrypt(await aesKey(inviteKey), enc.subarray(0, 12), utf8("invite"), enc.subarray(12));
  return keyringFromJSON(JSON.parse(fromUtf8(pt)));
}

/** obsync://join#<server>,<invite token>,<I base64url> */
export function buildInviteLink(server: string, token: string, inviteKey: Uint8Array): string {
  return `obsync://join#${encodeURIComponent(server)},${token},${b64url(inviteKey)}`;
}

export function parseInviteLink(link: string): { server: string; token: string; inviteKey: Uint8Array } {
  const m = /^obsync:\/\/join#([^,]+),([^,]+),([A-Za-z0-9_-]+)$/.exec(link.trim());
  if (!m) throw new Error("not an obsync invite link");
  return { server: linkServer(m[1], "invite"), token: m[2], inviteKey: fromB64url(m[3]) };
}

/**
 * A create link, `obsync://create#<server>,<cr_token>`, minted on the server
 * host (`obsync vault create`) or on its admin page after a security-key
 * sign-in. It carries no key: the first device makes the vault keys itself.
 */
export function buildCreateLink(server: string, token: string): string {
  return `obsync://create#${encodeURIComponent(server.replace(/\/+$/, ""))},${token}`;
}

export function parseCreateLink(link: string): { server: string; token: string } {
  const m = /^obsync:\/\/create#([^,]+),(cr_[A-Za-z0-9_-]+)$/.exec(link.trim());
  if (!m) throw new Error("not an obsync create link");
  return { server: linkServer(m[1], "create"), token: m[2] };
}

export function isCreateLink(link: string): boolean {
  return link.trim().startsWith("obsync://create#");
}

/**
 * The server must be a bare http(s) origin (plus an optional path). The
 * string is shown to the person before anything is sent, so a userinfo
 * prefix ("https://sync.owner.example@evil.example") must not be able to
 * dress the attacker's host up as the owner's, and no other scheme makes
 * sense for a fetch target.
 */
function linkServer(encoded: string, kind: string): string {
  const server = decodeURIComponent(encoded).replace(/\/+$/, "");
  let u: URL;
  try {
    u = new URL(server);
  } catch {
    throw new Error(`the ${kind} link does not name a valid server`);
  }
  if ((u.protocol !== "https:" && u.protocol !== "http:") || u.username || u.password || u.search || u.hash || !u.hostname) {
    throw new Error(`the ${kind} link's server must be a plain http(s) address`);
  }
  return server;
}

/** See VaultCrypto.authToken. */
export async function authTokenFor(epochKey: Uint8Array): Promise<string> {
  return "va_" + b64url(await hkdf(epochKey, new Uint8Array(0), INFO_AUTH));
}

// ---------- recovery passphrase ----------

export interface RecoveryMaterial {
  /** Goes to the server as recovery_enc. */
  recoveryEnc: Uint8Array;
  /** The PBKDF2 salt, also stored by the server and handed to joiners before any proof. */
  salt: Uint8Array;
  /** Goes to the server as pub_kex of the recovery identity. */
  pub: Uint8Array;
  /** Bearer for the recovery join route; the server stores only its hash. */
  authToken: string;
}

/**
 * One 32-byte PBKDF2 output, expanded by HKDF into the wrap key and the auth
 * token. Asking PBKDF2 for 64 bytes would cost the defender two SHA-256
 * blocks per iteration while an attacker tests one; HKDF keeps the two
 * halves independent at the attacker's single-block price.
 */
async function pbkdf2(passphrase: string, salt: Uint8Array, iterations = RECOVERY_ITERATIONS): Promise<{ wrapKey: Uint8Array; auth: Uint8Array }> {
  const base = await subtle.importKey("raw", B(utf8(passphrase.normalize("NFC"))), "PBKDF2", false, ["deriveBits"]);
  const seed = new Uint8Array(await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: B(salt), iterations }, base, 256));
  return { wrapKey: await hkdf(seed, new Uint8Array(0), utf8("obsync/recovery/wrap/v1")), auth: await hkdf(seed, new Uint8Array(0), utf8("obsync/recovery/auth/v1")) };
}

export function recoveryAuthToken(auth: Uint8Array): string {
  return "rc_" + b64url(auth);
}

/** Create a recovery identity: a fresh keypair whose private key is wrapped under the passphrase. */
export async function createRecovery(passphrase: string, rng: Rng = defaultRng): Promise<RecoveryMaterial> {
  const kp = await generateKeypair();
  const priv = await importPriv(kp.privJwk);
  const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", priv));
  const salt = rng(16);
  const { wrapKey, auth } = await pbkdf2(passphrase, salt);
  const nonce = rng(12);
  const ct = await gcmEncrypt(await aesKey(wrapKey), nonce, utf8("recovery"), pkcs8);
  return { recoveryEnc: concat(new Uint8Array([1]), salt, nonce, ct), salt, pub: kp.pub, authToken: recoveryAuthToken(auth) };
}

/**
 * Step one of a recovery join: from the passphrase and the salt the server
 * hands out freely, derive the wrap key and the auth token. The server
 * releases the wrapped private key only against the auth token, so a wrong
 * passphrase costs an online, rate-limited request and nothing is available
 * to guess at offline.
 */
export async function deriveRecovery(passphrase: string, salt: Uint8Array, iterations = RECOVERY_ITERATIONS): Promise<{ wrapKey: Uint8Array; authToken: string }> {
  const { wrapKey, auth } = await pbkdf2(passphrase, salt, iterations);
  return { wrapKey, authToken: recoveryAuthToken(auth) };
}

/** Step two: open the wrapped private key with the derived wrap key. */
export async function openRecoveryWith(wrapKey: Uint8Array, recoveryEnc: Uint8Array): Promise<JsonWebKey> {
  if (recoveryEnc.length < 1 + 16 + 12 + 16 || recoveryEnc[0] !== 1) throw new CryptoError("bad recovery blob");
  const nonce = recoveryEnc.subarray(17, 29);
  let pkcs8: Uint8Array;
  try {
    pkcs8 = await gcmDecrypt(await aesKey(wrapKey), nonce, utf8("recovery"), recoveryEnc.subarray(29));
  } catch {
    throw new CryptoError("wrong passphrase");
  }
  const priv = await subtle.importKey("pkcs8", B(pkcs8), { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  return subtle.exportKey("jwk", priv);
}

/** Both steps at once, for callers that already hold the blob (tests, vectors). */
export async function openRecovery(passphrase: string, recoveryEnc: Uint8Array): Promise<{ privJwk: JsonWebKey; authToken: string }> {
  if (recoveryEnc.length < 1 + 16 + 12 + 16 || recoveryEnc[0] !== 1) throw new CryptoError("bad recovery blob");
  const { wrapKey, authToken } = await deriveRecovery(passphrase, recoveryEnc.subarray(1, 17));
  return { privJwk: await openRecoveryWith(wrapKey, recoveryEnc), authToken };
}

// ---------- compression (optional, feature-detected) ----------

/**
 * Run `data` through a transform stream and collect the output, giving up
 * as soon as more than `limit` bytes have come out: the rest is never
 * produced, so a decompression bomb costs one chunk past the limit, not
 * its full size.
 */
async function pipe(data: Uint8Array, stream: { readable: ReadableStream; writable: WritableStream }, limit = Infinity): Promise<Uint8Array> {
  const w = stream.writable.getWriter();
  const done = w.write(B(data)).then(() => w.close());
  // A failed write (the reader cancelled under it) must not become an unhandled rejection.
  done.catch(() => {});
  const chunks: Uint8Array[] = [];
  let total = 0;
  const r = stream.readable.getReader();
  for (;;) {
    const { value, done: d } = await r.read();
    if (d) break;
    total += value.byteLength;
    if (total > limit) {
      await r.cancel().catch(() => {});
      throw new CryptoError(`decompressed data exceeds ${limit} bytes`);
    }
    chunks.push(value);
  }
  await done;
  return concat(...chunks);
}

export async function deflate(data: Uint8Array): Promise<Uint8Array | null> {
  if (typeof CompressionStream === "undefined") return null;
  try {
    return await pipe(data, new CompressionStream("deflate-raw"));
  } catch {
    return null;
  }
}

export async function inflate(data: Uint8Array, limit = MAX_PLAIN): Promise<Uint8Array> {
  if (typeof DecompressionStream === "undefined") throw new CryptoError("compressed blob but no DecompressionStream in this runtime", "environment");
  // The constructor failing is about this runtime (a WebView that has the
  // class but not deflate-raw), never about the bytes: environment.
  let stream: DecompressionStream;
  try {
    stream = new DecompressionStream("deflate-raw");
  } catch (e) {
    throw new CryptoError(`this runtime's DecompressionStream cannot inflate deflate-raw: ${(e as Error)?.message ?? e}`, "environment");
  }
  try {
    return await pipe(data, stream, limit);
  } catch (e) {
    if (e instanceof CryptoError) throw e; // the size limit
    // Running out of memory while collecting the output says nothing about the bytes.
    if (e instanceof RangeError) throw new CryptoError(`out of memory while decompressing: ${e.message}`, "environment");
    // The decompressor rejected the body: not deflate, truncated, corrupt.
    throw new CryptoError(`malformed compressed body: ${(e as Error)?.message ?? e}`);
  }
}

export { bytesEqual };
