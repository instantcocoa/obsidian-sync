/**
 * The sync engine (DESIGN.md §6). Platform-free: it talks to a VaultFS, a
 * StateStore, a Client and a VaultCrypto, and reports through EngineHooks.
 *
 * Three rules carry everything:
 *   1. Local state is a cache. Truth is "hash of bytes on disk" versus
 *      "head blob on the server". Losing state.json costs a rescan, nothing
 *      else.
 *   2. Every write to disk is preceded by an intent record (`inflight`) and
 *      a fresh disk check under a per-path lock. We never overwrite bytes we
 *      have not hashed.
 *   3. Conflicts never block. Same bytes collapse, text merges three-way
 *      against the exact base blob, everything else becomes a sibling file.
 */

import { VaultCrypto, CryptoError, unwrapEpochKey, type FileMeta, PAD_BLOCK, MAX_PLAIN } from "./crypto";
import { fromB64, bytesEqual } from "./encoding";
import { ConcurrentLocalEdit, sameStat, type FileStat, type StateStore, type VaultFS } from "./fs";
import { mergeJson, mergeText } from "./merge";
import { CHUNK_MAX, CHUNK_MIN, CHUNK_THRESHOLD, MAX_CHUNKS, gearTable, split } from "./chunks";
import { conflictOrigin } from "./paths";
import { aliasesConfigDir, compileExclusions, conflictPath, fromLogical, isJsonPath, isSafeDevicePath, isSafeLogicalPath, isTextPath, toLogical, logicalAliasesConfigDir, isConfigLogical } from "./paths";
import { NetworkError, Client, HttpError, type Feed, type OpInput, type OpResult, type WireOp } from "./transport";

// ---------- types ----------

export interface FileEntry {
  /** blob_id of the bytes last synced for this path; null = known deleted. */
  hash: string | null;
  /** Server head seq this entry corresponds to (the base for local edits). */
  seq: number;
  /** Server time (ms) of the op behind this entry; decides "which side is newer" after a server restore (§6.8). */
  at?: number;
  /** Disk stat at the time of sync; a cheap "maybe changed" check. */
  size: number;
  mtime: number;
  /** Set when the remote head was recorded but not written because the path is excluded here. */
  excluded?: true;
  /** Device id that wrote this version (from the op), when known. */
  by?: string;
  /**
   * The newest version of this path that stopped the app twice while being
   * written here (a phone out of memory), so it is not tried again. Kept on
   * the path, not in a list: there is nothing to overflow, a later version
   * is applied as usual, and a server restore clears it.
   */
  skip?: number;
}

export interface Inflight {
  blob: string | null;
  seq: number;
  size: number;
  mtime: number;
  /**
   * For a merge: the id of the local bytes it was computed from. Found on
   * disk at the next start, they mean the write never happened and the edit
   * is intact (they are neither the merge nor the base, and must not be
   * taken for the torn remains of the write).
   */
  from?: string;
}

export interface State {
  version: 1;
  cursor: number;
  /** op_id at `cursor`, when known; the server checks it so a restore from backup is never mistaken for "nothing new". */
  cursorOp?: string;
  epoch: number;
  /** The roster hash the server last reported, and the live device ids seen then (to announce newcomers). */
  roster?: string;
  devices?: string[];
  /** keyed by logical path ($CONFIG-mapped) */
  files: Record<string, FileEntry>;
  dirty: string[];
  inflight: Record<string, Inflight>;
  /**
   * Remote ops the filesystem refused because a folder on their path is
   * spelled differently on this volume (a case-only rename done elsewhere,
   * the old folder not yet emptied). Retried each sync without rewinding the
   * cursor, dropped when a newer op for the path arrives or after `tries`
   * runs out.
   */
  deferred?: Record<string, { path_id: string; seq: number; since: number; tries: number; op?: WireOp }>;
  /**
   * The chunked version being written right now, saved before the work
   * starts. Found at the next launch, it means the app died applying it
   * (a phone killed for memory); twice for the same op and the op is skipped,
   * so one oversized version cannot crash a device at every launch.
   */
  applying?: { seq: number; path?: string; tries: number; size?: number };
  /**
   * The smallest version size (bytes, at least CEILING_FLOOR) that has
   * stopped the app twice on this device. Versions this size or larger are
   * skipped without being tried, so a member's many oversized versions cost a
   * device two crashes in all, not two each. Rebuild local sync state clears
   * it; a server restore does not (it is about this device, not the log).
   */
  ceiling?: number;
  /** Before 1.0.4: ops skipped by seq. Read once and dropped (skips now live on the file entry). */
  poisoned?: number[];
  /** Conflict copies this device made itself (vault path → time), so the review dialog can tell them from look-alikes. */
  siblings?: Record<string, number>;
  /**
   * The op last posted for each path (path → op_id) whose answer has not
   * been read yet, saved before the request goes out. A reply can be lost
   * after the server accepted the op (the app suspended, the network cut);
   * the next pull then delivers this device's own version, and whatever was
   * typed since is a later edit of it, not a concurrent one.
   */
  posted?: Record<string, string>;
}

export interface EngineConfig {
  vaultId: string;
  deviceId: string;
  deviceName: string;
  /** Live device ids known at enrolment (kept by the plugin beside the identity), so a lost state file cannot hide a newcomer. */
  knownDevices?: string[];
  /** Device ECDH private key, to unwrap keybox rows after a rotation. */
  privJwk: JsonWebKey;
  exclusions: string[];
  compress?: boolean;
  pad?: boolean;
  debounceMs?: number;
  pollIntervalMs?: number;
  dotScanIntervalMs?: number;
  parallel?: number;
  massDelete?: { min: number; fraction: number };
  /** Disable the WebSocket (tests, or environments without one). */
  noLive?: boolean;
  /**
   * When a config-folder file this device has never synced differs from the
   * vault's version, adopt the vault's version instead of keeping a conflict
   * copy (§6.6). Default true. Tests set false to reproduce the pre-rule
   * behaviour; there is no reason to turn it off in normal use.
   */
  adoptConfig?: boolean;
}

export type Phase = "idle" | "scanning" | "syncing" | "offline" | "error";

export interface Status {
  phase: Phase;
  pending: number;
  lastSync?: number;
  message?: string;
  progress?: { done: number; total: number };
}

export interface EngineHooks {
  log?: (level: "debug" | "info" | "warn" | "error", msg: string, data?: unknown) => void;
  onStatus?: (s: Status) => void;
  /** A remote op could not be applied (undecryptable blob, unusable name) and was skipped. */
  onSkipped?: (devPath: string, reason: string) => void;
  /** Called after a remote change was written (or removed) on disk. Device path. */
  afterApply?: (path: string, kind: "put" | "delete") => void;
  /** Called when a conflict sibling was created. Device paths. */
  onConflict?: (path: string, siblingPath: string) => void;
  /** Asked before applying a suspiciously large set of local deletions. */
  confirmMassDelete?: (paths: string[]) => Promise<boolean>;
  /** Keys changed (rotation seen); persist them. */
  onKeysChanged?: () => void;
  /**
   * The server's epoch went backwards. Expected only after a server restore
   * from a pre-rotation backup (§6.8); a lying server could say it too, so
   * the user must see it, not just the console.
   */
  onEpochRegressed?: (from: number, to: number) => void;
  /** Devices that appeared in the roster since the last sync. The roster is the trust boundary; a stranger here is the leak signal. */
  onNewDevices?: (devices: { id: string; name: string }[]) => void;
  /** The live roster as last seen; the plugin persists it beside the identity. */
  onRosterChanged?: (ids: string[]) => void;
}

const DEFAULTS = {
  adoptConfig: true,
  debounceMs: 1500,
  pollIntervalMs: 20_000,
  dotScanIntervalMs: 15_000,
  parallel: 8,
  massDelete: { min: 50, fraction: 0.2 },
};

export class SyncError extends Error {}

/**
 * Blobs fetched ahead of the op that needs them, by id. Holds promises so a
 * download can be in flight while an earlier op is being written; the
 * applier starts at most `parallel` of them and drops each entry once its
 * op is done, so a batch of 500 photos costs `parallel` blobs of memory,
 * not the whole batch.
 */
type BlobCache = Map<string, Promise<Uint8Array>>;

/** The local file changed between the apply decision and the write; the decision is remade. */

/** A write refused because another program holds the file (Windows sharing violation, a read-only or locked file). */
/**
 * The filesystem refused to write through a FOLDER the volume spells
 * differently; transient once that folder is emptied or renamed. A file
 * twin at the end of the path ("refusing to replace it") is not matched: it
 * is skipped and reported, never retried, or a case-only rename would loop.
 */
function isAliasRefusal(e: unknown): boolean {
  return /folder spelled differently on this volume; refusing to write through it/.test(String((e as Error)?.message ?? e));
}

function isFileInUse(e: unknown): boolean {
  return /\b(EBUSY|EPERM|EACCES|EAGAIN|ETXTBSY)\b|sharing violation|being used by another process/i.test(String((e as Error)?.message ?? e));
}

// ---------- engine ----------

export class Engine {
  state: State = { version: 1, cursor: 0, epoch: 1, files: {}, dirty: [], inflight: {} };
  private dirty = new Set<string>();
  /** Remote puts whose write failed because the file was in use; retried each cycle (see retryBusy). */
  private busy = new Set<string>();
  private busyReported = new Set<string>();
  private locks = new Map<string, Promise<void>>();
  private excluded: (p: string) => boolean;
  private syncing: Promise<void> | null = null;
  private wantSync = false;
  /** Paths whose push was held back until the next pull (their conflict head could not be trusted and sat above the cursor). */
  private pullFirst = new Set<string>();
  private pullFirstRounds = 0;
  /** Paths whose current bytes must be pushed even if unchanged, to supersede a head nobody can read. */
  private supersede = new Set<string>();
  /** Device folders a remote deletion took a file out of; removed after the pull if left empty (see pruneEmptied). */
  private emptied = new Set<string>();
  private healAfterBatch: { logical: string; seq: number; at: number }[] = [];
  private kickTimer: ReturnType<typeof setTimeout> | null = null;
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private dotTimer: ReturnType<typeof setInterval> | null = null;
  private saveTimer: ReturnType<typeof setTimeout> | null = null;
  private unsub: (() => void) | null = null;
  private ws: WebSocket | null = null;
  private wsBackoff = 1000;
  private wsLastMessage = 0;
  /** What a device sees once its token is revoked (another device removed it). */
  static readonly REMOVED_MESSAGE = "This device was removed from the vault. Leave this vault, or re-join with an invite link.";
  /** Server heartbeats every 25 s; three missed ones means the channel is dead. */
  private static readonly WS_STALE_MS = 80_000;
  private stopped = true;
  private status: Status = { phase: "idle", pending: 0 };
  /** Local deletions held back by the mass-deletion guard, awaiting confirmation. */
  heldDeletes: string[] = [];
  private cfg: Required<Omit<EngineConfig, "noLive" | "compress" | "pad" | "knownDevices">> & EngineConfig;

  constructor(
    public readonly fs: VaultFS,
    private readonly store: StateStore,
    public readonly client: Client,
    public readonly vc: VaultCrypto,
    config: EngineConfig,
    private readonly hooks: EngineHooks = {},
  ) {
    this.cfg = { ...DEFAULTS, ...config };
    this.excluded = compileExclusions(config.exclusions);
  }

  // ----- lifecycle -----

  async start(): Promise<void> {
    this.stopped = false;
    await this.loadState();
    this.unsub = this.fs.onChange((p) => this.noteChange(p));
    if (!this.cfg.noLive) this.connectLive();
    this.pollTimer = setInterval(() => {
      // Fallback poll, and a liveness check on the WebSocket: a silently dead
      // socket (sleep, NAT timeout, proxy) would otherwise never reconnect.
      if (this.ws && this.ws.readyState === WebSocket.OPEN && Date.now() - this.wsLastMessage > Engine.WS_STALE_MS) {
        this.log("info", "live channel stale; reconnecting");
        const dead = this.ws;
        this.ws = null;
        dead.close();
        this.connectLive();
      }
      this.kick(0);
    }, this.cfg.pollIntervalMs);
    this.dotTimer = setInterval(() => void this.scan({ onlyDot: true }).catch((e) => this.log("warn", "dot scan failed", e)), this.cfg.dotScanIntervalMs);
    // Startup: reconcile disk with state in the background, then sync.
    void this.scan()
      .catch((e) => this.log("error", "startup scan failed", e))
      .then(() => this.kick(0));
  }

  async stop(): Promise<void> {
    this.stopped = true;
    this.unsub?.();
    this.unsub = null;
    if (this.pollTimer) clearInterval(this.pollTimer);
    if (this.dotTimer) clearInterval(this.dotTimer);
    if (this.kickTimer) clearTimeout(this.kickTimer);
    this.pollTimer = this.dotTimer = this.kickTimer = null;
    this.ws?.close();
    this.ws = null;
    if (this.syncing) await this.syncing.catch(() => {});
    await this.flushState();
  }

  setExclusions(patterns: string[]): Promise<void> {
    this.cfg.exclusions = patterns;
    this.excluded = compileExclusions(patterns);
    return this.scan()
      .catch((e) => this.log("error", "scan after exclusion change failed", e))
      .then(() => this.kick(0));
  }

  /** Request a sync soon (debounced). `delay` 0 = as soon as the loop is free. */
  /** Set once the server said our token is revoked; nothing short of a restart clears it. */
  private revoked = false;
  /**
   * Set while resetToServer() runs: the device path of the folder (under
   * .trash, so excluded from sync) that receives every local version the
   * server's head replaces. Null in normal operation, when a local
   * difference is a conflict to resolve, never something to discard.
   */
  private serverWins: string | null = null;
  private discarded: string[] = [];
  /**
   * Plaintext this device already holds for blobs the batch being applied
   * writes under another name (a rename or a copy made elsewhere): read
   * from the local file before the batch's deletes run, verified against the
   * blob id, and used instead of a download. Empty outside applyBatch.
   */
  private localPlain = new Map<string, Uint8Array>();
  /** Local files whose names can never sync, reported once each (DESIGN §6.5). */
  private reportedUnsyncable = new Set<string>();

  kick(delay = this.cfg.debounceMs): void {
    if (this.stopped || this.revoked) return;
    if (this.kickTimer) clearTimeout(this.kickTimer);
    this.kickTimer = setTimeout(() => {
      this.kickTimer = null;
      void this.sync();
    }, delay);
  }

  /**
   * Return once everything on this disk is on the server; throw, saying why,
   * when it cannot be. For a checkpoint, which must not silently miss an edit.
   * A few rounds, because someone may be typing meanwhile.
   */
  async uploadAll(): Promise<void> {
    for (let round = 0; round < 3; round++) {
      await this.scan();
      await this.sync();
      if (this.stopped) throw new Error("sync is off on this device");
      if (this.heldDeletes.length) throw new Error(`${this.heldDeletes.length} deletions are waiting for your confirmation (Apply held deletions)`);
      if (this.status.phase === "error" || this.status.phase === "offline") throw new Error(this.status.message ?? this.status.phase);
      if (this.dirty.size === 0) return;
    }
    throw new Error(`${this.dirty.size} changed files are not uploaded yet; try again in a moment`);
  }

  getStatus(): Status {
    return this.status;
  }

  // ----- state persistence -----

  private async loadState(): Promise<void> {
    let raw: string | null = null;
    try {
      raw = await this.store.load();
    } catch (e) {
      // Obsidian does not await onunload, so a plugin reload can read the
      // state file while the previous instance's final flush is still
      // replacing it (seen with OS-keychain protection, whose unlock needs no
      // user input: the new engine started and died here, leaving the vault
      // without a live channel until the next Obsidian restart). State is a
      // cache: start empty and rescan.
      this.log("warn", "state.json could not be read; rescanning", e);
    }
    if (raw) {
      try {
        const s = JSON.parse(raw) as State;
        if (s.version === 1) this.state = s;
      } catch (e) {
        this.log("warn", "state.json unreadable; rescanning", e);
      }
    }
    this.dirty = new Set(this.state.dirty);
    if (this.state.epoch > this.vc.keyring.current) this.vc.keyring.current = this.state.epoch;
    delete this.state.poisoned;
    const a = this.state.applying;
    if (a && a.tries >= 2 && a.path) {
      // The app died twice while writing this version: skip it from now on.
      this.markSkip(a.path, a.seq);
      if (a.size !== undefined && a.size >= Engine.CEILING_FLOOR) this.state.ceiling = Math.min(this.state.ceiling ?? Infinity, a.size);
      delete this.state.applying;
      this.log("error", `op ${a.seq} for ${a.path} stopped the app twice while being applied; skipping it`);
    }
    // Folders emptied by another device's deletions before this version
    // removed them (or before a crash) are still there: queue the parents of
    // every tombstone that is not our own for the first sync's sweep.
    for (const [logical, f] of Object.entries(this.state.files)) {
      if (f.hash === null && f.by !== this.cfg.deviceId && !this.excluded(logical)) this.noteEmptied(this.device(logical));
    }
  }

  private saveChain: Promise<void> = Promise.resolve();

  private scheduleSave(): void {
    if (this.saveTimer || this.stopped) return; // stop() does its own final flush
    this.saveTimer = setTimeout(() => void this.flushState(), 500);
  }

  /** Persist state. Saves are serialised so two never race on the temp file. */
  flushState(): Promise<void> {
    if (this.saveTimer) clearTimeout(this.saveTimer);
    this.saveTimer = null;
    this.state.dirty = [...this.dirty];
    const json = JSON.stringify(this.state);
    this.saveChain = this.saveChain.then(() => this.store.save(json)).catch((e) => this.log("warn", "state save failed", e));
    return this.saveChain;
  }

  /** Forget everything and rescan; the next sync re-derives state from hashes. */
  async rebuildState(): Promise<void> {
    this.state = { version: 1, cursor: 0, epoch: this.vc.keyring.current, files: {}, dirty: [], inflight: {} };
    this.dirty.clear();
    await this.flushState();
    await this.scan();
    this.kick(0);
  }

  /**
   * One-way reset: make this device's files identical to the vault on the
   * server, uploading nothing. Every local version the server's head
   * replaces, and every file that exists only here, is moved (bytes and
   * mtime) under `.trash/obsync-reset-<time>/` at its vault path; nothing is
   * deleted outright. Returns the vault paths that were moved. The opposite
   * of rebuildState(), which keeps every local difference and resolves it.
   *
   * Runs as the sync slot holder so no ordinary sync interleaves. If it fails
   * midway (the network, say) the state is that of a fresh device: the next
   * ordinary sync finishes the job the safe way, treating what is left as
   * conflicts rather than discards.
   */
  async resetToServer(): Promise<string[]> {
    if (this.stopped || this.revoked) throw new Error("not connected");
    if (this.syncing) await this.syncing.catch(() => undefined);
    const run = (async () => {
      const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
      const dir = `.trash/obsync-reset-${stamp}`;
      this.serverWins = dir;
      this.discarded = [];
      this.heldDeletes = [];
      this.pullFirst.clear();
      this.state = { version: 1, cursor: 0, epoch: this.vc.keyring.current, files: {}, dirty: [], inflight: {} };
      this.dirty.clear();
      await this.flushState();
      this.setStatus({ phase: "syncing", message: "resetting to the server's copy" });
      try {
        // Cursor 0: the snapshot of every head, applied with serverWins set,
        // so a differing local file is moved aside and the head written.
        await this.pull();
        // What the snapshot never mentioned exists only here.
        for (const st of await this.fs.list()) {
          if (this.unsyncable(st.path)) continue;
          const logical = this.logical(st.path);
          if (this.excluded(logical)) continue;
          const e = this.state.files[logical];
          if (e && e.hash !== null) continue;
          await this.discardLocal(st.path);
          await this.fs.remove(st.path);
          this.noteEmptied(st.path);
          if (e) this.dirty.delete(logical);
        }
        // "Identical to the server" includes the folders: the ones the
        // snapshot's tombstones and the removals above left empty go too.
        await this.pruneEmptied();
      } finally {
        this.serverWins = null;
        await this.flushState();
      }
      await this.scan();
      this.setStatus({ phase: "idle", lastSync: Date.now(), message: undefined });
      this.log("info", `reset to the server's copy; ${this.discarded.length} local version(s) moved to ${dir}`);
      return this.discarded;
    })();
    this.syncing = run.then(
      () => undefined,
      () => undefined,
    );
    try {
      return await run;
    } finally {
      this.syncing = null;
      this.kick(0);
    }
  }

  /** During a reset: park the local bytes of `devPath` under the reset folder, at the same vault path. */
  private async discardLocal(devPath: string, bytes?: Uint8Array | null): Promise<void> {
    const dir = this.serverWins;
    if (!dir) throw new Error("discardLocal outside a reset");
    const st = await this.fs.stat(devPath);
    if (!st) return;
    const data = bytes ?? (await this.fs.read(devPath));
    await this.fs.write(`${dir}/${devPath}`, data, st.mtime);
    this.discarded.push(devPath);
    this.log("info", `reset: ${devPath} differs from the server; local version moved to ${dir}/${devPath}`);
  }

  // ----- helpers -----

  private log(level: "debug" | "info" | "warn" | "error", msg: string, data?: unknown): void {
    this.hooks.log?.(level, msg, data);
  }

  private setStatus(patch: Partial<Status>): void {
    this.status = { ...this.status, ...patch, pending: this.dirty.size };
    // Once revoked, nothing (a scan finishing, a manual kick) may show ✓ again.
    if (this.revoked) this.status = { ...this.status, phase: "error", message: Engine.REMOVED_MESSAGE };
    this.hooks.onStatus?.(this.status);
  }

  private logical(devPath: string): string {
    return toLogical(devPath.normalize("NFC"), this.fs.configDir);
  }

  /** Local paths that must never be synced: unsafe shapes, or a real folder literally named $CONFIG. */
  private unsyncable(devPath: string): boolean {
    return !isSafeDevicePath(devPath.normalize("NFC"));
  }

  private device(logical: string): string {
    return fromLogical(logical, this.fs.configDir);
  }

  private async withLock<T>(path: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.locks.get(path) ?? Promise.resolve();
    let release!: () => void;
    const mine = new Promise<void>((r) => (release = r));
    this.locks.set(path, prev.then(() => mine));
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.locks.get(path) === mine) this.locks.delete(path);
    }
  }

  private statMatches(e: FileEntry | Inflight | undefined, st: FileStat): boolean {
    return !!e && e.size === st.size && e.mtime === st.mtime;
  }

  private async hashFile(devPath: string): Promise<{ bytes: Uint8Array; hash: string }> {
    const bytes = await this.fs.read(devPath);
    return { bytes, hash: await this.vc.blobId(bytes) };
  }

  private markDirty(logical: string): void {
    if (!this.dirty.has(logical)) {
      this.dirty.add(logical);
      this.scheduleSave();
    }
    this.setStatus({});
  }

  // ----- watcher input -----

  /** A change hint for a device path. Cheap: stat now, hash only if the stat moved. */
  noteChange(devPath: string): void {
    if (this.unsyncable(devPath)) return;
    const logical = this.logical(devPath);
    if (this.excluded(logical)) return;
    void this.withLock(logical, async () => {
      const st = await this.fs.stat(devPath);
      const e = this.state.files[logical];
      if (!st) {
        if (e && e.hash !== null) this.markDirty(logical);
        return;
      }
      if (this.statMatches(e, st) || this.statMatches(this.state.inflight[logical], st)) return;
      const { hash } = await this.hashFile(devPath);
      if (e && e.hash === hash) {
        // Touched, not changed (e.g. a tool rewrote identical bytes). Update the stat.
        e.size = st.size;
        e.mtime = st.mtime;
        this.scheduleSave();
        return;
      }
      this.markDirty(logical);
    })
      .then(() => this.kick())
      .catch((err) => this.log("warn", `change check failed for ${devPath}`, err));
  }

  // ----- scanner -----

  /**
   * Full reconcile of disk against state (DESIGN.md §6.3). Uses stats to
   * skip unchanged files, hashes the rest, and queues local puts and deletes.
   */
  async scan(opts: { onlyDot?: boolean } = {}): Promise<void> {
    if (this.stopped || this.revoked) return;
    this.setStatus({ phase: "scanning" });
    try {
      // The dot-only scan covers root-level dot entries (config dir, .trash…),
      // which is also exactly what listDot() returns, so "missing" below is
      // judged against the same universe.
      const inDotScope = (logical: string) => isConfigLogical(logical) || logical.startsWith(".");
      const all = opts.onlyDot && this.fs.listDot ? await this.fs.listDot() : await this.fs.list();
      const seen = new Set<string>();
      let n = 0;
      const unsyncable: string[] = [];
      for (const st of all) {
        if (this.unsyncable(st.path)) {
          if (!this.reportedUnsyncable.has(st.path)) {
            this.reportedUnsyncable.add(st.path);
            unsyncable.push(st.path);
          }
          continue;
        }
        const logical = this.logical(st.path);
        if (opts.onlyDot && !inDotScope(logical)) continue;
        seen.add(logical);
        if (this.excluded(logical)) continue;
        const e = this.state.files[logical];
        const inflight = this.state.inflight[logical];
        if (inflight) {
          await this.resolveInflight(logical, st);
          continue;
        }
        if (e && e.hash !== null && this.statMatches(e, st)) continue;
        if (this.dirty.has(logical)) continue; // will be hashed at push time
        // Stat moved or unknown file: hash to decide.
        const { hash } = await this.hashFile(st.path);
        if (e && e.hash === hash) {
          e.size = st.size;
          e.mtime = st.mtime;
          this.scheduleSave();
        } else {
          this.markDirty(logical);
        }
        if (++n % 200 === 0) await new Promise((r) => setTimeout(r, 0)); // yield to UI
      }
      // Files in state but gone from disk → local deletions (with guard).
      const missing: string[] = [];
      for (const [logical, e] of Object.entries(this.state.files)) {
        if (opts.onlyDot && !inDotScope(logical)) continue;
        if (seen.has(logical) || e.hash === null || e.excluded || this.excluded(logical)) continue;
        if (this.state.inflight[logical]) continue;
        missing.push(logical);
      }
      await this.queueDeletions(missing, Object.keys(this.state.files).length);
      await this.flushState();
      // Names no device can carry (DESIGN §6.5: ? * : < > " | \ and control
      // characters, which Obsidian itself refuses on some platforms) stay
      // local. Said once per file, so a vault brought over from another tool
      // learns which of its files are not travelling.
      if (unsyncable.length) {
        const label = unsyncable.length === 1 ? unsyncable[0] : `${unsyncable.length} files (${unsyncable.slice(0, 3).join(", ")}${unsyncable.length > 3 ? ", …" : ""})`;
        this.log("warn", `not synced, name unusable on other platforms: ${unsyncable.join(", ")}`);
        this.hooks.onSkipped?.(label, "the name contains a character (? * : < > \" | \\) that cannot sync; rename the file to sync it");
      }
    } finally {
      this.setStatus({ phase: this.status.phase === "scanning" ? "idle" : this.status.phase });
    }
  }

  private async queueDeletions(missing: string[], total: number): Promise<void> {
    if (missing.length === 0) return;
    const g = this.cfg.massDelete;
    if (missing.length >= g.min && missing.length >= total * g.fraction) {
      this.log("warn", `holding ${missing.length} local deletions pending confirmation`);
      this.heldDeletes = missing;
      const ok = this.hooks.confirmMassDelete ? await this.hooks.confirmMassDelete(missing.map((p) => this.device(p))) : false;
      if (!ok) return;
      this.heldDeletes = [];
    }
    for (const p of missing) this.markDirty(p);
  }

  /** Apply deletions previously held by the mass-deletion guard. */
  applyHeldDeletes(): void {
    for (const p of this.heldDeletes) this.markDirty(p);
    this.heldDeletes = [];
    this.kick(0);
  }

  /** An interrupted write: decide from the bytes on disk what actually happened. */
  private async resolveInflight(logical: string, st: FileStat | null): Promise<void> {
    const inf = this.state.inflight[logical];
    const devPath = this.device(logical);
    if (inf.blob === null) {
      // A delete was in flight. If the file is gone, the delete completed.
      if (!st) this.state.files[logical] = { hash: null, seq: inf.seq, size: 0, mtime: 0 };
      delete this.state.inflight[logical];
      this.scheduleSave();
      return;
    }
    if (!st) {
      // Never written. Replay from before this op.
      this.rewindCursor(inf.seq - 1);
      delete this.state.inflight[logical];
      return;
    }
    const { hash } = await this.hashFile(devPath);
    if (hash === inf.blob) {
      this.state.files[logical] = { hash, seq: inf.seq, size: st.size, mtime: st.mtime };
    } else if (hash === this.state.files[logical]?.hash) {
      // Old bytes still there: the write never happened. Replay.
      this.rewindCursor(inf.seq - 1);
    } else if (inf.from !== undefined && hash === inf.from) {
      // The edit a merge was computed from, untouched: the app died between
      // the intent record and the write. Still a local edit; replay the
      // other version and merge again.
      this.markDirty(logical);
      this.rewindCursor(inf.seq - 1);
    } else {
      // Partial bytes of our own interrupted write. They are not a user edit:
      // record them as "what we last synced" at the old base so the pending
      // remote op simply overwrites them instead of spawning a conflict copy.
      // "Not a user edit" is an inference from the record alone, and a save
      // by the editor inside the same few milliseconds would look the same,
      // so the bytes are kept in the trash before they are given up.
      await this.keepInterrupted(devPath, st);
      this.log("warn", `interrupted write detected for ${devPath}; re-applying remote version`);
      const old = this.state.files[logical];
      this.state.files[logical] = { hash, seq: old?.seq ?? 0, size: st.size, mtime: st.mtime };
      this.dirty.delete(logical);
      this.rewindCursor(inf.seq - 1);
    }
    delete this.state.inflight[logical];
    this.scheduleSave();
  }

  /** A copy of what an interrupted write left, under `.trash/obsync-interrupted/` at its vault path. Best effort. */
  private async keepInterrupted(devPath: string, st: FileStat): Promise<void> {
    if (st.size === 0) return;
    try {
      const kept = `.trash/obsync-interrupted/${devPath}`;
      await this.fs.write(kept, await this.fs.read(devPath), st.mtime);
      this.log("info", `what was in ${devPath} is kept as ${kept}`);
    } catch (e) {
      this.log("warn", `could not keep a copy of what an interrupted write left in ${devPath}`, e);
    }
  }

  private rewindCursor(to: number): void {
    if (to < this.state.cursor) {
      this.state.cursor = Math.max(0, to);
      this.state.cursorOp = undefined;
    }
  }

  // ----- sync loop -----

  /** Run one pull → merge → push cycle. Concurrent calls coalesce. */
  async sync(): Promise<void> {
    if (this.stopped) return;
    if (this.syncing) {
      this.wantSync = true;
      return this.syncing;
    }
    this.syncing = (async () => {
      try {
        do {
          this.wantSync = false;
          this.setStatus({ phase: "syncing", message: undefined });
          await this.retryBusy();
          await this.retryDeferred();
          try {
            await this.pull();
            await this.pruneEmptied();
            for (const p of this.pullFirst) this.markDirty(p);
            this.pullFirst.clear();
            await this.push();
          } finally {
            // Acceptance covers one sync: armed and unused, it must not wait
            // for a later, possibly hostile, regression.
            this.restoreAccepted = false;
          }
          this.setStatus({ phase: "idle", lastSync: Date.now() });
        } while (this.wantSync && !this.stopped);
        this.pullFirstRounds = 0;
      } catch (err) {
        const offline = err instanceof TypeError || err instanceof NetworkError || (err instanceof HttpError && err.transient);
        let message = String((err as Error).message ?? err);
        if (err instanceof HttpError && err.status === 401) {
          if (/vault authority/i.test(err.body)) {
            // Our authority token is stale: another device rotated between
            // our pull and push. The next sync adopts the new epoch.
            message = "keys changed on another device; syncing again";
            this.wantSync = true;
          } else {
            // Token revoked. Retrying would only flap the status between
            // ✓ and ✗ every poll; stay put until the user leaves or re-joins.
            message = Engine.REMOVED_MESSAGE;
            this.revoked = true;
            this.ws?.close();
            this.ws = null;
          }
        }
        this.setStatus({ phase: offline ? "offline" : "error", message });
        this.log(offline ? "info" : "error", "sync failed", err);
      } finally {
        await this.flushState();
        this.syncing = null;
      }
    })();
    return this.syncing;
  }

  /**
   * Writes that failed because the file was in use: decide from the bytes on
   * disk what happened, exactly as after a crash. Old bytes still there means
   * the write never happened and the cursor rewinds so the pull applies the
   * op again; it fails again while the lock is held and lands once it goes.
   */
  /**
   * Park a refused op for later (see State.deferred): only what identifies
   * the path and the version seen, never the row itself, because a key
   * rotation may re-encrypt the row meanwhile. Reported once, naming the
   * folder spelling.
   */
  private deferOp(logical: string, op: WireOp, why: string): void {
    const cur = (this.state.deferred ??= {})[logical];
    const tries = (cur?.tries ?? 0) + 1;
    this.state.deferred[logical] = { path_id: op.path_id, seq: op.seq, since: cur?.since ?? Date.now(), tries };
    this.scheduleSave();
    if (tries === 1) {
      const m = /"([^"]+)" resolves to a folder spelled differently/.exec(why);
      this.log("warn", `op ${op.seq} for ${logical} waits for a folder to be renamed: ${why}`);
      this.hooks.onSkipped?.(this.device(logical), `a folder on its path${m ? ` ("${m[1]}")` : ""} exists on this device under a different spelling (case). It will be retried once that folder is emptied or renamed to match`);
    }
  }

  /**
   * Retry the ops parked by deferOp, in place, without touching the cursor.
   * Each is first probed (nothing downloaded while the folder is still
   * misspelled), then fetched fresh from the server's history (the row may
   * have been re-encrypted by a rotation) and run through the same checks
   * as a pulled op. Dropped with a notice after DEFERRED_MAX_AGE, or when
   * the server no longer has the version.
   */
  private async retryDeferred(): Promise<void> {
    const d = this.state.deferred;
    if (!d) return;
    for (const [logical, entry] of Object.entries(d)) {
      const pathId = entry.path_id ?? entry.op?.path_id;
      const seq = entry.seq ?? entry.op?.seq ?? 0;
      const since = entry.since ?? Date.now();
      if (!pathId) {
        delete d[logical];
        continue;
      }
      if (Date.now() - since > Engine.DEFERRED_MAX_AGE) {
        delete d[logical];
        this.log("error", `op ${seq} for ${logical}: gave up after ${Math.round((Date.now() - since) / 3_600_000)} h; the folder spelling on this device still differs`);
        this.hooks.onSkipped?.(this.device(logical), 'a folder on its path has been spelled differently on this device for a day; rename the folder here to match the other devices, then run "Rebuild local sync state"');
        continue;
      }
      // Cheap probe first: while the folder is still misspelled there is
      // nothing to download, decrypt or write.
      const why = await this.fs.aliasRefusal?.(this.device(logical));
      if (why && isAliasRefusal(new Error(why))) {
        entry.tries = (entry.tries ?? 0) + 1;
        continue;
      }
      try {
        const head = (await this.client.history(this.cfg.vaultId, pathId)).sort((a, b) => b.seq - a.seq)[0];
        if (!head || head.seq < seq) {
          // Gone, or the server now has only something older than what was
          // parked (a restore from backup): the ordinary rewind handling and
          // the next change to the file take it from here.
          delete d[logical];
          this.hooks.onSkipped?.(this.device(logical), "the server no longer has this version; the next change to the file will bring it over");
          continue;
        }
        const meta = await this.decodeOp(head);
        if (meta) Object.assign(head, await this.full(head));
        if (!meta) {
          delete d[logical]; // decodeOp reported why
          continue;
        }
        await this.withLock(logical, () => this.applyRemote(logical, head, meta, new Map()));
        delete d[logical];
        this.log("info", `op ${head.seq} for ${logical} applied after ${entry.tries} deferred attempt(s)`);
      } catch (e) {
        if (isAliasRefusal(e)) {
          delete this.state.inflight[logical]; // nothing was written
          entry.tries = (entry.tries ?? 0) + 1;
          continue;
        }
        if (e instanceof NetworkError || (e instanceof HttpError && e.transient)) throw e;
        delete d[logical];
        this.log("error", `op ${seq} for ${logical} could not be applied on retry; dropping it`, e);
        this.hooks.onSkipped?.(this.device(logical), `it could not be applied (${String((e as Error).message ?? e)}); the next change to the file will bring it over`);
      }
    }
    if (Object.keys(d).length === 0) delete this.state.deferred;
    this.scheduleSave();
  }

  /**
   * The newest readable, consistent version of a path beneath a bad head and
   * above what this device last synced, or null. Used when a conflict head
   * cannot be trusted: the honest work under it must still be resolved
   * against, not superseded.
   */
  private async newestReadableBelow(logical: string, bad: WireOp): Promise<{ op: WireOp; meta: FileMeta } | null> {
    const have = this.state.files[logical]?.seq ?? 0;
    const hist = (await this.client.history(this.cfg.vaultId, bad.path_id)).sort((a, b) => b.seq - a.seq);
    for (const op of hist) {
      if (op.seq >= bad.seq) continue;
      if (op.seq <= have) break;
      const meta = await this.decodeOp(op, () => {});
      if (meta) return { op: await this.full(op), meta };
    }
    return null;
  }

  /** How long a deferred op is retried before it is dropped with a notice: a day. */
  static readonly DEFERRED_MAX_AGE = 24 * 60 * 60 * 1000;

  private async retryBusy(): Promise<void> {
    for (const logical of [...this.busy]) {
      this.busy.delete(logical);
      await this.withLock(logical, async () => {
        if (!this.state.inflight[logical]) return;
        await this.resolveInflight(logical, await this.fs.stat(this.device(logical)));
      });
    }
  }

  /**
   * The server's head sequence is below our cursor: it was restored from a
   * backup and has forgotten ops we (and maybe other devices) already
   * synced, and it is handing out sequence numbers we have already seen.
   * Reconcile every state entry against the server's current heads
   * (DESIGN.md §6.8):
   *   - the server has our last synced version in the path's history: it
   *     moved on legitimately after the restore; take its head as usual;
   *   - it has never seen our version (that op was lost): our copy is the
   *     newer one; rebase it on the server's head and push it again, which
   *     also re-uploads any blob the restore dropped;
   *   - the path is unknown to the server: push it as a new file.
   * Nothing on disk is touched here; the pull and push that follow do the
   * work through the ordinary conflict rules, so nothing can be lost.
   */
  private async recoverFromRewind(serverSeq: number): Promise<void> {
    const v = this.cfg.vaultId;
    this.log("warn", `server sequence went backwards (${this.state.cursor} -> ${serverSeq}); reconciling against a restored server`);
    // Sequence numbers are re-issued by a restore: a skip recorded by seq
    // could now name a different version.
    delete this.state.applying;
    for (const e of Object.values(this.state.files)) delete e.skip;
    const snap = await this.fullSnapshot(v);
    await this.adoptEpoch(snap.epoch, snap.min_epoch);
    const heads = new Map<string, WireOp>();
    for (const op of snap.ops) heads.set(op.path_id, op);
    let rebased = 0;
    for (const [logical, e] of Object.entries(this.state.files)) {
      if (this.state.inflight[logical]) continue;
      const pid = await this.vc.pathId(logical);
      const head = heads.get(pid);
      if (head && head.seq === e.seq && head.blob_id === e.hash) continue;
      if (!head) {
        // Never reached the restored server. A tombstone needs nothing; a file is created again.
        delete this.state.files[logical];
        if (e.hash !== null) this.markDirty(logical);
        rebased++;
        continue;
      }
      const known = e.hash === head.blob_id || (e.hash !== null && (await this.client.history(v, pid)).some((o) => o.blob_id === e.hash));
      if (known) {
        // The server moved on after the restore; let the snapshot apply its head on top of our base.
        e.seq = e.hash === head.blob_id ? head.seq : 0;
      } else if (e.at === undefined || head.created_at <= e.at) {
        // Our synced version was lost and the server's head predates it: ours is
        // the newer one. Rebase on the head and push it.
        e.hash = head.blob_id;
        e.seq = head.seq;
        this.markDirty(logical);
        rebased++;
      } else {
        // Our synced version was lost, and another device has written this path
        // since the restore. Neither side knows the other's bytes: treat ours
        // as a local edit with no base, so the pull resolves it like any
        // concurrent edit (sibling copy, head applied) and nothing is dropped.
        e.hash = null;
        e.seq = 0;
        rebased++;
      }
    }
    this.state.cursor = 0;
    this.state.cursorOp = undefined;
    this.scheduleSave();
    this.log("info", `restored-server reconciliation: ${rebased} path(s) reconciled`);
  }

  // ----- keys -----

  /** Fetch keybox rows and adopt any epoch keys we do not have. */
  async refreshKeys(minEpoch?: number): Promise<void> {
    const rows = await this.client.keybox(this.cfg.vaultId);
    let changed = false;
    for (const r of rows) {
      if (this.vc.keyring.epochs.has(r.epoch)) continue;
      try {
        const { epochKey } = await unwrapEpochKey(this.cfg.privJwk, this.cfg.vaultId, r.epoch, this.cfg.deviceId, fromB64(r.wrapped));
        this.vc.addEpoch(r.epoch, epochKey);
        changed = true;
      } catch (e) {
        this.log("warn", `could not unwrap epoch ${r.epoch} key`, e);
      }
    }
    if (minEpoch && minEpoch > 1) {
      const before = this.vc.keyring.epochs.size;
      this.vc.pruneBelow(minEpoch);
      if (this.vc.keyring.epochs.size !== before) changed = true;
    }
    if (changed) {
      this.state.epoch = this.vc.keyring.current;
      this.hooks.onKeysChanged?.();
    }
  }

  // ----- pull -----

  /** The head op of every path, gathered page by page (the server clamps a page like `changes`). */
  private async fullSnapshot(v: string): Promise<Feed> {
    let since = 0;
    const ops: WireOp[] = [];
    for (;;) {
      const page = await this.client.snapshot(v, { since, limit: 500 });
      ops.push(...page.ops);
      if (!page.more || page.ops.length === 0) return { ...page, ops };
      since = page.ops[page.ops.length - 1].seq;
    }
  }

  private async pull(): Promise<void> {
    const v = this.cfg.vaultId;
    if (this.regressionNoticed && !this.restoreAccepted) {
      // Paused on a regression: one cheap request per cycle, not a snapshot.
      const info = await this.client.vault(v);
      if (info.epoch < this.vc.keyring.current) throw new SyncError(`the server's key epoch is still behind (${this.vc.keyring.current} -> ${info.epoch}); sync stays paused until "Accept server restore"`);
    }
    if (this.state.cursor === 0) {
      const snap = await this.fullSnapshot(v);
      await this.adoptEpoch(snap.epoch, snap.min_epoch);
      await this.watchRoster(snap.roster);
      await this.applyBatch(snap.ops);
      this.state.cursor = snap.cursor;
      this.state.cursorOp = snap.cursor_op_id;
      this.scheduleSave();
      return;
    }
    for (;;) {
      const feed = await this.client.changes(v, this.state.cursor, { limit: 500, expect: this.state.cursorOp });
      if (feed.rewound || (feed.seq !== undefined && feed.seq < this.state.cursor)) {
        await this.recoverFromRewind(feed.seq ?? 0);
        return this.pull();
      }
      await this.adoptEpoch(feed.epoch, feed.min_epoch);
      await this.watchRoster(feed.roster);
      if (feed.ops.length === 0) break;
      await this.applyBatch(feed.ops);
      this.state.cursor = feed.cursor;
      if (feed.cursor_op_id) this.state.cursorOp = feed.cursor_op_id;
      this.scheduleSave();
      if (!feed.more) break;
    }
  }

  private noteEmptied(devPath: string): void {
    const i = devPath.lastIndexOf("/");
    if (i > 0) this.emptied.add(devPath.slice(0, i));
  }

  /**
   * Folders are not synced, only files. A folder moved or deleted elsewhere
   * arrives as deletions of everything in it, which would leave the folder
   * itself behind, empty, on this device for good. After a pull (so a
   * rename inside the folder has already put its new name back), remove
   * each folder a remote deletion emptied, then its parents while they are
   * empty too. Never a root-level dot folder (the config dir, .trash).
   */
  private async pruneEmptied(): Promise<void> {
    if (!this.fs.removeFolderIfEmpty || this.emptied.size === 0) return;
    const dirs = [...this.emptied].sort((a, b) => b.length - a.length);
    this.emptied.clear();
    const kept = new Set<string>();
    for (const start of dirs) {
      for (let dir = start; dir; dir = dir.slice(0, Math.max(0, dir.lastIndexOf("/")))) {
        if (kept.has(dir) || (dir.startsWith(".") && !dir.includes("/"))) break;
        let gone = false;
        try {
          gone = await this.fs.removeFolderIfEmpty(dir);
        } catch (e) {
          this.log("warn", `could not remove the emptied folder ${dir}`, e);
        }
        if (!gone) {
          kept.add(dir);
          break;
        }
      }
    }
  }

  /**
   * The feed carries a hash of the live roster. When it moves, fetch the
   * roster and announce every device that was not there before (never on
   * the first look, which is simply the roster this device joined).
   */
  private async watchRoster(hash: string | undefined): Promise<void> {
    if (!hash || hash === this.state.roster) return;
    const live = (await this.client.devices(this.cfg.vaultId)).filter((d) => !d.revoked_at);
    // What counts as "already there": the roster last seen (state file), or
    // the one the plugin kept beside the identity since enrolment. With
    // neither (a fresh engine, a lost state file, a rebuild) the roster's
    // own timestamps decide: a device enrolled after this one is news, one
    // enrolled before it was there when we joined. A lost state file can
    // therefore never hide a newcomer.
    const baseline = this.state.devices ?? this.cfg.knownDevices;
    const known = new Set(baseline ?? []);
    const me = live.find((d) => d.id === this.cfg.deviceId);
    const added: { id: string; name: string }[] = [];
    for (const d of live) {
      if (d.id === this.cfg.deviceId) continue;
      const isNew = baseline !== undefined ? !known.has(d.id) : me !== undefined && d.created_at > me.created_at;
      if (!isNew) continue;
      added.push({ id: d.id, name: d.recovery ? "(recovery passphrase)" : d.name_enc ? await this.vc.decryptName(fromB64(d.name_enc), d.id) : "(unnamed)" });
    }
    this.state.devices = live.map((d) => d.id);
    this.state.roster = hash;
    this.scheduleSave();
    this.hooks.onRosterChanged?.(this.state.devices);
    if (added.length) {
      this.log("warn", `new device(s) in the roster: ${added.map((a) => a.name).join(", ")}`);
      this.hooks.onNewDevices?.(added);
    }
  }

  /** Set by acceptServerRestore: the next epoch regression is taken as a real restore and adopted. */
  private restoreAccepted = false;
  private regressionNoticed = "";

  /**
   * The person confirmed that the server was restored from a backup taken
   * before a key rotation, so the next sync may adopt the older epoch the
   * server reports instead of refusing to write under it.
   */
  acceptServerRestore(): void {
    this.restoreAccepted = true;
    this.regressionNoticed = "";
    this.kick(0);
  }

  /** True while a server-reported epoch regression keeps sync paused. */
  regressionPending(): boolean {
    return this.regressionNoticed !== "";
  }

  private async adoptEpoch(epoch: number, minEpoch: number): Promise<void> {
    if (epoch !== this.vc.keyring.current || !this.vc.keyring.epochs.has(epoch) || minEpoch > 1) {
      await this.refreshKeys(minEpoch);
      if (!this.vc.keyring.epochs.has(epoch)) throw new SyncError(`no key for vault epoch ${epoch}; this device may have been removed`);
      if (epoch < this.vc.keyring.current) {
        // The server's epoch went backwards: it was restored from a backup
        // taken before a rotation (§6.8). Its authority hash and its keybox
        // are the old epoch's, and refreshKeys just re-learned that key from
        // the restored keybox, so everything we encrypt or sign from now on
        // uses it again. A later rotation moves forward as usual.
        const from = this.vc.keyring.current;
        if (!this.restoreAccepted) {
          // Not adopted on the server's word alone: a lying server could say
          // this to make every device encrypt new content under a key a
          // removed member still holds. Sync stops here until a person who
          // knows a backup was restored accepts it (acceptServerRestore).
          const key = `${from}->${epoch}`;
          if (this.regressionNoticed !== key) {
            this.regressionNoticed = key;
            this.hooks.onEpochRegressed?.(from, epoch);
          }
          throw new SyncError(`the server's key epoch went backwards (${from} -> ${epoch}); sync is paused until "Accept server restore" is run, if a backup really was restored`);
        }
        this.restoreAccepted = false;
        this.log("error", `vault epoch went backwards (${from} -> ${epoch}); restore accepted, using the restored epoch key`);
        this.vc.keyring.current = epoch;
        // The newer keys stay in the keyring: they still open any blob written
        // under them that the restore left behind, and enrolment only offers
        // the server epochs it knows (finishEnrol filters), so keeping them
        // costs nothing. Dropping them would make a regression silent and final.
        this.hooks.onKeysChanged?.();
      }
      this.state.epoch = epoch;
    }
  }

  /** Decrypt metadata, prefetch needed blobs in parallel, then apply in order. */
  /**
   * Decrypt and validate one remote op's metadata (DESIGN.md §6.5): the path
   * must be a plain relative vault path, the one the op is keyed by, not an
   * alias of the config dir, and the metadata's blob must be the row's. Null
   * (reported) when the op must not be applied on this device.
   */
  private async decodeOp(op: WireOp, report: (label: string, why: string) => void = (l, w) => this.hooks.onSkipped?.(l, w)): Promise<FileMeta | null> {
    let meta: FileMeta | null = null;
    try {
      meta = await this.vc.decryptMeta(op.path_id, fromB64(op.meta_enc));
    } catch (e) {
      if (e instanceof CryptoError && /epoch/.test(e.message)) {
        // A key we may simply not have fetched yet: refresh once. If the
        // row still names an epoch nobody has (a member's garbage header),
        // it is skipped like any other bad op; it must never throw out of
        // the pull, or the cursor would stop here for every device.
        await this.refreshKeys();
        try {
          meta = await this.vc.decryptMeta(op.path_id, fromB64(op.meta_enc));
        } catch (e2) {
          this.log("error", `cannot decrypt metadata for op ${op.seq} even after refreshing keys; skipping`, e2);
          report(`(op ${op.seq})`, "its metadata names a key no device has; the server's record of this change is unusable");
        }
      } else {
        this.log("error", `cannot decrypt metadata for op ${op.seq}; skipping`, e);
        report(`(op ${op.seq})`, "its metadata cannot be read; the server's record of this change is unusable");
      }
    }
    // The path comes from another device. It must be a plain relative
    // vault path and it must be the path this op is actually keyed by;
    // otherwise a compromised member could write outside the vault or
    // smuggle a file past the exclusion rules under another path's id.
    if (meta && (!isSafeLogicalPath(meta.path) || (await this.vc.pathId(meta.path)) !== op.path_id || logicalAliasesConfigDir(meta.path, this.fs.configDir) || aliasesConfigDir(this.device(meta.path), this.fs.configDir))) {
      this.log("error", `op ${op.seq} carries an unsafe or mismatched path; refusing to apply it`, { path: meta.path });
      // Report it like any other skipped op: the user should know a file
      // exists in the vault that this device will never show.
      report(meta.path, "the name is not allowed on this device");
      meta = null;
    }
    // The op row (blob_id beside meta_enc) is not authenticated; the
    // metadata is. An op whose metadata names a different blob than the
    // row has been re-pointed by whoever holds the database.
    if (meta && meta.blob !== undefined && meta.blob !== op.blob_id) {
      this.log("error", `op ${op.seq}: metadata names blob ${meta.blob ?? "null"} but the op carries ${op.blob_id ?? "null"}; refusing to apply it`, { path: meta.path });
      report(meta.path, "the server's record of this change is inconsistent");
      meta = null;
    }
    // Paths are keyed by their NFC form (path_id above proves meta.path is
    // already NFC, since pathId normalises); keep the string NFC too so the
    // on-disk name matches what the scanner will see.
    if (meta) meta.path = meta.path.normalize("NFC");
    return meta;
  }

  private async applyBatch(ops: WireOp[]): Promise<void> {
    type Decoded = { op: WireOp; meta: FileMeta | null; logical: string };
    const decoded: Decoded[] = [];
    // Rejections are reported once per batch, not once per row: a member's
    // thousand bad rows must not become a thousand notices on every device.
    const rejected: { label: string; why: string }[] = [];
    for (const op of ops) {
      const meta = await this.decodeOp(op, (label, why) => rejected.push({ label, why }));
      decoded.push({ op, meta, logical: meta?.path ?? "" });
    }
    if (rejected.length === 1) this.hooks.onSkipped?.(rejected[0].label, rejected[0].why);
    else if (rejected.length > 1) {
      this.hooks.onSkipped?.(`${rejected.length} changes (${rejected.slice(0, 3).map((r) => r.label).join(", ")}${rejected.length > 3 ? ", …" : ""})`, "the server's records of these changes are unusable on this device; the log lists each one");
    }
    // A rejected op that is the newest for its path leaves the path headless
    // for every device that has not got it yet (a fresh device skips the head
    // and shows nothing). A device that holds a readable version heals it:
    // after this batch is applied it re-pushes its bytes over the bad head.
    const newestByPath = new Map<string, WireOp>();
    for (const d of decoded) newestByPath.set(d.op.path_id, d.op);
    const badHeads = decoded.filter((d) => !d.meta && newestByPath.get(d.op.path_id) === d.op).map((d) => d.op);
    if (badHeads.length) {
      const byId = new Map<string, string>();
      for (const logical of Object.keys(this.state.files)) byId.set(await this.vc.pathId(logical), logical);
      for (const op of badHeads) {
        const logical = byId.get(op.path_id);
        if (logical) this.healAfterBatch.push({ logical, seq: op.seq, at: op.created_at });
      }
    }
    // Only the last op per path in this batch matters. Deletes go first: a
    // rename on a case-insensitive volume ("Note.md" -> "note.md") is a delete
    // and a put whose names are the same file there, and the put can only
    // land once the old name is gone.
    const last = new Map<string, Decoded>();
    for (const d of decoded) if (d.meta) last.set(d.logical, d);
    // An op of ours whose answer was lost (state.posted), with another
    // device's version already on top of it in this batch. Only the newest
    // op is applied below, so take ours as the base first: what was typed
    // here since is then an edit of the version the other device built on,
    // not of the one before it. Nothing is downloaded or written for this.
    if (this.state.posted && !this.serverWins) {
      for (const d of decoded) {
        if (!d.meta || last.get(d.logical) === d || this.state.posted[d.logical] !== d.op.op_id) continue;
        await this.withLock(d.logical, () => this.applyRemoteOnce(d.logical, d.op, d.meta!, new Map(), true));
      }
    }
    const ordered = [...last.values()].sort((x, y) => Number(x.op.blob_id !== null) - Number(y.op.blob_id !== null));
    // Blobs we will probably write (skip excluded and already-synced), fetched
    // a bounded window ahead of the op being applied. `meta.size` is known
    // here and bounds what each download may be before anything is decrypted
    // (writeRemote); the window bounds how many are held at once.
    const queue: string[] = [];
    const uses = new Map<string, number>(); // ops in this batch still to use each blob
    const counted = new Set<Decoded>();
    await this.gatherLocalPlain(ordered.filter((d) => d.op.blob_id && !this.excluded(d.logical) && this.state.files[d.logical]?.hash !== d.op.blob_id).map((d) => d.op.blob_id!));
    for (const d of ordered) {
      if (this.excluded(d.logical) || !d.op.blob_id) continue;
      if (this.state.files[d.logical]?.hash === d.op.blob_id) continue;
      if (this.localPlain.has(d.op.blob_id)) continue; // already on this device under another name
      if (d.op.chunks?.length) continue; // chunked: fetched chunk by chunk when applied, reusing what the old file holds
      // A large single blob is fetched inside the crash guard when applied,
      // not ahead of it: the download and its inflate are what can kill a phone.
      if ((d.meta?.size ?? 0) > CHUNK_THRESHOLD) continue;
      if (!uses.has(d.op.blob_id)) queue.push(d.op.blob_id);
      uses.set(d.op.blob_id, (uses.get(d.op.blob_id) ?? 0) + 1);
      counted.add(d);
    }
    const blobs: BlobCache = new Map();
    const window = Math.max(1, Math.min(this.cfg.parallel, 8));
    let nextFetch = 0;
    const prefetch = () => {
      while (nextFetch < queue.length && blobs.size < window) {
        const id = queue[nextFetch++];
        if (blobs.has(id)) continue;
        const p = this.client.getBlob(this.cfg.vaultId, id);
        // A failed prefetch is forgotten so fetchBlob tries again on demand;
        // the handler below keeps a never-awaited rejection from surfacing.
        p.catch((e) => {
          this.log("warn", `blob ${id.slice(0, 8)} fetch failed; will retry`, e);
          if (blobs.get(id) === p) blobs.delete(id);
        });
        blobs.set(id, p);
      }
    };
    prefetch();
    let done = 0;
    for (const d of ordered) {
      try {
        await this.withLock(d.logical, () => this.applyRemote(d.logical, d.op, d.meta!, blobs));
        if (this.state.deferred?.[d.logical]) delete this.state.deferred[d.logical]; // superseded: the newer op is on disk
      } catch (e) {
        // One bad op must never wedge the vault: an undecryptable blob (a
        // key holder uploaded garbage under a real id), a name the local
        // file system refuses, or a vanished parent. Transport failures are
        // retried as a whole; everything else is logged and skipped, and the
        // cursor moves on. A later op for the path heals it.
        if (e instanceof NetworkError || (e instanceof HttpError && e.transient)) throw e;
        if (isAliasRefusal(e)) {
          // Nothing was written; forget the in-flight record so the busy
          // path does not rewind the cursor to this op every cycle.
          delete this.state.inflight[d.logical];
          this.deferOp(d.logical, d.op, String((e as Error).message));
        } else if (isFileInUse(e) && this.state.inflight[d.logical]) {
          // Another program holds the file open (Windows: EBUSY/EPERM for a
          // note open in an editor or being scanned). The inflight record
          // says what we meant to write; retry at the next cycle instead of
          // waiting for someone to edit the file again. Reported once.
          this.busy.add(d.logical);
          this.log("warn", `op ${d.op.seq} for ${d.logical} could not be written because the file is in use; will retry`, e);
          if (!this.busyReported.has(d.logical)) {
            this.busyReported.add(d.logical);
            this.hooks.onSkipped?.(this.device(d.logical), "the file is in use by another program; it will be retried");
          }
        } else {
          this.log("error", `op ${d.op.seq} for ${d.logical} could not be applied; skipping`, e);
          this.hooks.onSkipped?.(this.device(d.logical), String((e as Error).message ?? e));
        }
      }
      this.setStatus({ progress: { done: ++done, total: last.size } });
      if (d.op.blob_id && counted.has(d)) {
        // One blob under many names is downloaded once per batch, not once
        // per name; only the ops that were counted release it.
        const left = (uses.get(d.op.blob_id) ?? 1) - 1;
        uses.set(d.op.blob_id, left);
        if (left <= 0) blobs.delete(d.op.blob_id);
      }
      prefetch();
    }
    this.setStatus({ progress: undefined });
    this.localPlain.clear();
    for (const h of this.healAfterBatch.splice(0)) {
      const e = this.state.files[h.logical];
      if (!e || e.hash === null) continue;
      this.log("warn", `op ${h.seq} is an unusable head for ${h.logical}; re-pushing this device's version over it so every device sees the file again`);
      this.state.files[h.logical] = { ...e, seq: h.seq, at: h.at };
      this.supersede.add(h.logical);
      this.markDirty(h.logical);
    }
  }

  /**
   * For the blobs a batch is about to write: find the ones this device
   * already has on disk under some path (the content id is a keyed hash of
   * the plaintext, so equal id means equal bytes) and keep their plaintext
   * for writeRemote. This is what makes a rename done elsewhere free here
   * too: the old name's delete is applied first, so the bytes are read now.
   * The bytes are re-hashed before use (the file may have changed since the
   * state entry was written) and the total held is bounded.
   */
  private async gatherLocalPlain(wanted: string[]): Promise<void> {
    this.localPlain.clear();
    if (wanted.length === 0) return;
    const want = new Set(wanted);
    let held = 0;
    const LIMIT = 256 * 1024 * 1024;
    for (const [logical, e] of Object.entries(this.state.files)) {
      if (want.size === 0) break;
      if (!e.hash || e.excluded || !want.has(e.hash)) continue;
      if (held + e.size > LIMIT) continue;
      try {
        const dev = this.device(logical);
        const st = await this.fs.stat(dev);
        if (!st || !this.statMatches(e, st)) continue;
        const { hash, bytes } = await this.hashFile(dev);
        if (hash !== e.hash) continue;
        this.localPlain.set(hash, bytes);
        held += bytes.length;
        want.delete(hash);
      } catch {
        /* unreadable: download it instead */
      }
    }
  }

  private async parallel<T>(items: T[], fn: (t: T) => Promise<void>, width = this.cfg.parallel): Promise<void> {
    const q = [...items];
    const workers = Array.from({ length: Math.min(width, q.length) }, async () => {
      while (q.length) await fn(q.shift()!);
    });
    await Promise.all(workers);
  }

  /**
   * Apply one remote op to disk (DESIGN.md §6.5). Caller holds the path lock.
   * `blobs` is a prefetch cache; a miss fetches on demand.
   */
  /**
   * Apply one remote op. The decision (converged, local edit, plain write)
   * is taken from a stat of the file; if the file changes before the write
   * lands (Obsidian saving a keystroke while a blob downloads), the write is
   * abandoned and the decision remade, so the edit becomes a merge or a
   * sibling instead of being overwritten.
   */
  /** Versions below this size never set the ceiling: two routine kills during a small download must not block every larger file. */
  static readonly CEILING_FLOOR = 64 * 1024 * 1024;

  private markSkip(logical: string, seq: number): void {
    const e = this.state.files[logical];
    this.state.files[logical] = e ? { ...e, skip: Math.max(e.skip ?? 0, seq) } : { hash: null, seq: 0, size: 0, mtime: 0, skip: seq };
  }

  private skipReported = new Set<string>();
  private reportSkip(logical: string): void {
    if (this.skipReported.has(logical)) return;
    this.skipReported.add(logical);
    this.hooks.onSkipped?.(this.device(logical), 'the newest version of this file is too large for this device to load (it stopped the app before), so it was skipped. A later version will be tried; "Rebuild local sync state" tries again now');
  }

  /** Upload a local edit of a path whose head this device skipped, as a conflict copy beside it. */
  private async keepEditBeside(p: { logical: string; bytes?: Uint8Array }): Promise<void> {
    this.dirty.delete(p.logical);
    if (!p.bytes) {
      this.reportSkip(p.logical);
      return;
    }
    const sib = await this.siblingFor(p.logical, p.bytes);
    const dev = this.device(sib);
    if (!(await this.fs.stat(dev))) await this.fs.write(dev, p.bytes, Date.now());
    (this.state.siblings ??= {})[sib] = Date.now();
    this.markDirty(sib);
    this.hooks.onSkipped?.(this.device(p.logical), `the newest version of this file is too large for this device to load, so your edit is saved and synced as ${dev}`);
  }

  /** A version found in a history page, with its chunk list fetched if the page left it out. */
  private async full(op: WireOp): Promise<WireOp> {
    if (!op.chunked || op.chunks?.length) return op;
    const f = await this.client.getOp(this.cfg.vaultId, op.seq);
    if (!f || f.op_id !== op.op_id || f.path_id !== op.path_id || f.blob_id !== op.blob_id) throw new Error(`op ${op.seq} could not be read whole from the server`);
    return f;
  }

  /**
   * Whether a remote version must not be loaded here: this path already
   * skipped it, or it is at least as large as a version that crashed this
   * device (marks the path when so).
   */
  private tooBig(logical: string, op: WireOp, size: number): boolean {
    const e = this.state.files[logical];
    if (e?.skip !== undefined && op.seq <= e.skip) return true;
    if (this.state.ceiling !== undefined && size >= this.state.ceiling && op.blob_id) {
      this.markSkip(logical, op.seq);
      return true;
    }
    return false;
  }

  private guardDepth = 0;

  /**
   * Run the work that reads and writes a chunked version (download, merge,
   * the write to disk) with a record of it saved first. If the app dies
   * inside, the record is still on disk at the next start; twice for the
   * same version and loadState marks it skipped on its path. Everything
   * that can hold a large version in memory goes through here: applying a
   * remote op, and resolving a push conflict against one.
   */
  private async guarded(logical: string, op: WireOp, size: number, fn: () => Promise<void>): Promise<void> {
    // Any version large enough to hurt, chunked or not: a single blob can
    // inflate to the same size (round 16, R1).
    const big = !!op.blob_id && ((op.chunks?.length ?? 0) > 0 || op.chunked === true || size > CHUNK_THRESHOLD);
    // Nothing to guard for a version already written or already skipped
    // here: arming for it would overwrite the record of the one that is
    // actually crashing, and its count would never reach two.
    const e = this.state.files[logical];
    if (!big || this.guardDepth > 0 || (e && (e.seq >= op.seq || (e.skip ?? 0) >= op.seq))) return fn();
    if (this.tooBig(logical, op, size)) {
      this.reportSkip(logical);
      return;
    }
    const prev = this.state.applying;
    this.state.applying = { seq: op.seq, path: logical, size, tries: prev && prev.seq === op.seq && prev.path === logical ? prev.tries + 1 : 1 };
    await this.flushState();
    this.guardDepth++;
    try {
      await fn();
      delete this.state.applying;
    } catch (e) {
      delete this.state.applying;
      throw e;
    } finally {
      this.guardDepth--;
    }
  }

  private async applyRemote(logical: string, op: WireOp, meta: FileMeta, blobs: BlobCache): Promise<void> {
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.guarded(logical, op, meta.size, () => this.applyRemoteOnce(logical, op, meta, blobs));
      } catch (e) {
        if (!(e instanceof ConcurrentLocalEdit) || attempt >= 4) throw e;
        this.log("info", `${this.device(logical)} changed while a remote version was being applied; deciding again`);
      }
    }
  }

  private async applyRemoteOnce(logical: string, op: WireOp, meta: FileMeta, blobs: BlobCache, ownOnly = false): Promise<void> {
    const devPath = this.device(logical);
    const e = this.state.files[logical];
    if (e && e.seq >= op.seq) return; // already applied (replay after a rewind)
    if (e?.skip !== undefined && op.seq <= e.skip) {
      this.reportSkip(logical);
      return;
    }
    if (this.excluded(logical)) {
      this.state.files[logical] = { hash: op.blob_id, seq: op.seq, at: op.created_at, size: meta.size, mtime: meta.mtime, excluded: true };
      this.scheduleSave();
      return;
    }
    const st = await this.fs.stat(devPath);
    // What is on disk, relative to what we last synced?
    let diskHash: string | null = null;
    let diskBytes: Uint8Array | null = null;
    if (st) {
      if (this.statMatches(e, st) && e!.hash) diskHash = e!.hash;
      else {
        const h = await this.hashFile(devPath);
        diskHash = h.hash;
        diskBytes = h.bytes;
      }
    }
    if (this.state.posted?.[logical] === op.op_id) {
      // Our own push, accepted by the server, its answer never read. The
      // file here is that version or a later edit of it: there is no other
      // side to merge with or to keep a copy against. Take the op as the
      // base; what differs on disk (an edit, a deletion, a file put back
      // after a pushed deletion) goes up next as the newer version.
      delete this.state.posted[logical];
      if (diskHash !== op.blob_id && !this.serverWins) {
        this.log("info", `${devPath}: the server had accepted this device's last push; continuing from it`);
        this.state.files[logical] = { hash: op.blob_id, seq: op.seq, at: op.created_at, size: -1, mtime: -1, by: op.device_id };
        this.markDirty(logical);
        this.scheduleSave();
        return;
      }
    }
    if (ownOnly) {
      // Superseded in this batch and the file is exactly our version (or a
      // reset is running): the newest op decides, nothing to do for this one.
      if (st && diskHash === op.blob_id) this.state.files[logical] = { hash: op.blob_id, seq: op.seq, at: op.created_at, size: st.size, mtime: st.mtime, by: op.device_id };
      return;
    }
    // Present and different from what we last synced means a local edit.
    const localEdited = !!st && diskHash !== (e?.hash ?? null);

    if (op.blob_id === null) {
      // Remote deletion.
      if (!st) {
        // Nothing to delete, but the folder may be here and empty: a first
        // snapshot or a reset meets tombstones for files it never had.
        this.noteEmptied(devPath);
        this.state.files[logical] = { hash: null, seq: op.seq, at: op.created_at, size: 0, mtime: 0 };
        this.dirty.delete(logical);
      } else if (diskHash !== (e?.hash ?? null) && !this.serverWins) {
        // Local edit vs remote delete: the edit wins; re-upload on top of the tombstone.
        this.log("info", `remote deleted ${devPath} but it was edited here; keeping local`);
        this.state.files[logical] = { hash: null, seq: op.seq, at: op.created_at, size: 0, mtime: 0 };
        this.markDirty(logical);
      } else {
        if (diskHash !== (e?.hash ?? null)) await this.discardLocal(devPath, diskBytes);
        this.state.inflight[logical] = { blob: null, seq: op.seq, size: 0, mtime: 0 };
        await this.flushState();
        await this.fs.remove(devPath);
        this.noteEmptied(devPath);
        delete this.state.inflight[logical];
        this.state.files[logical] = { hash: null, seq: op.seq, at: op.created_at, size: 0, mtime: 0 };
        this.dirty.delete(logical);
        this.hooks.afterApply?.(devPath, "delete");
      }
      this.scheduleSave();
      return;
    }

    // Remote put.
    if (diskHash === op.blob_id) {
      // Converged (echo of our own upload, or both sides wrote the same bytes).
      this.state.files[logical] = { hash: op.blob_id, seq: op.seq, at: op.created_at, size: st!.size, mtime: st!.mtime, by: op.device_id };
      if (this.state.siblings && op.device_id !== this.cfg.deviceId) delete this.state.siblings[logical];
      this.dirty.delete(logical);
      this.scheduleSave();
      return;
    }
    if (st && localEdited) {
      if (this.serverWins) {
        // A reset: the server's head wins; the local version is parked, not merged.
        await this.discardLocal(devPath, diskBytes);
        await this.writeRemote(logical, op, meta, blobs, st);
        return;
      }
      if (!e && this.cfg.adoptConfig && isConfigLogical(logical)) {
        // A device that has never synced this config file (typically one that
        // just joined) is adopting the vault's configuration: its own copy is
        // Obsidian's defaults, not an edit worth preserving. Remote wins.
        this.log("info", `adopting vault configuration for ${devPath}`);
        await this.writeRemote(logical, op, meta, blobs, st);
        return;
      }
      // Concurrent local edit. Resolve (merge or sibling), never overwrite.
      const local = diskBytes ?? (await this.fs.read(devPath));
      await this.resolveConflict(logical, local, diskHash!, op, meta, blobs, st);
      return;
    }
    if (!st && e && e.hash !== null && this.dirty.has(logical)) {
      // Locally deleted, remotely changed: remote content wins (nothing of ours is lost, the
      // deletion was of an older version). Fall through and write it.
      this.dirty.delete(logical);
    }
    await this.writeRemote(logical, op, meta, blobs, st);
  }

  private async fetchBlob(id: string, blobs?: BlobCache): Promise<Uint8Array> {
    const cached = blobs?.get(id);
    if (cached) {
      try {
        return await cached;
      } catch {
        /* the prefetch failed; fetch on demand below */
      }
    }
    const b = await this.client.getBlob(this.cfg.vaultId, id);
    blobs?.set(id, Promise.resolve(b));
    return b;
  }

  private gear?: Promise<Uint32Array>;
  private gearTable(): Promise<Uint32Array> {
    return (this.gear ??= this.vc.cdcSeed().then(gearTable));
  }

  /** A large file as chunks with their ids, or null when it is stored as one blob. */
  private async chunksOf(bytes: Uint8Array): Promise<{ ids: string[]; parts: Uint8Array[] } | null> {
    if (bytes.length <= CHUNK_THRESHOLD) return null;
    const parts = split(bytes, await this.gearTable());
    if (parts.length > MAX_CHUNKS) throw new Error(`file of ${bytes.length} bytes needs ${parts.length} chunks; the limit is ${MAX_CHUNKS}`);
    const ids: string[] = [];
    for (const p of parts) ids.push(await this.vc.blobId(p));
    return { ids, parts };
  }

  private async decryptFetched(id: string, ct: Uint8Array, maxPlain: number): Promise<Uint8Array> {
    // Ciphertext is at most the plaintext plus one padding block and the
    // headers (compression is kept only when it shrinks); anything larger
    // cannot be what the authenticated metadata describes, so it is refused
    // before a byte of it is decrypted.
    if (ct.length > maxPlain + PAD_BLOCK + 256) throw new Error(`blob ${id} is ${ct.length} bytes of ciphertext for at most ${maxPlain} bytes of content; refusing to decrypt it`);
    try {
      return await this.vc.decryptBlob(id, ct, { maxPlain });
    } catch (e) {
      if (e instanceof CryptoError && /epoch/.test(e.message)) {
        await this.refreshKeys();
        return await this.vc.decryptBlob(id, ct, { maxPlain });
      }
      throw e;
    }
  }

  /**
   * The plaintext of a remote version. One blob for an ordinary file. For a
   * chunked one (op.chunks): the chunks this device already holds in the
   * current file at `devPath` are taken from disk, the rest are downloaded,
   * and the reassembled content must have the authenticated size and hash
   * to op.blob_id (which the metadata binds). The chunk list itself comes
   * from the server unauthenticated; a wrong, reordered or truncated list
   * fails that final check and nothing is written.
   */
  private async fetchContent(op: WireOp, meta: FileMeta, blobs?: BlobCache, devPath?: string): Promise<Uint8Array> {
    const blobId = op.blob_id!;
    const ids = op.chunks ?? [];
    if (ids.length === 0) return this.decryptFetched(blobId, await this.fetchBlob(blobId, blobs), meta.size);
    // Everything below is bounded before a byte is fetched or allocated. The
    // size is authenticated but chosen by whichever member wrote it; the
    // list is not authenticated at all. An honest chunked file is larger than
    // CHUNK_THRESHOLD and at most MAX_PLAIN, like any file; every chunk but
    // the last is longer than CHUNK_MIN, none longer than CHUNK_MAX.
    const size = meta.size;
    if (!Number.isSafeInteger(size) || size <= CHUNK_THRESHOLD || size > MAX_PLAIN) throw new Error(`op ${op.seq}: a chunked version of ${size} bytes is outside what this device accepts`);
    const most = Math.min(MAX_CHUNKS, Math.floor(size / CHUNK_MIN) + 1);
    const least = Math.ceil(size / CHUNK_MAX);
    if (ids.length > most || ids.length < least) throw new Error(`op ${op.seq} lists ${ids.length} chunks for ${size} bytes; refusing it`);
    const have = new Map<string, Uint8Array>();
    if (devPath) {
      try {
        const st = await this.fs.stat(devPath);
        if (st && st.size > CHUNK_THRESHOLD && st.size <= MAX_PLAIN) {
          const cur = await this.chunksOf(await this.fs.read(devPath));
          if (cur) cur.ids.forEach((id, i) => have.set(id, cur.parts[i]));
        }
      } catch {
        /* nothing reusable */
      }
    }
    // Chunks are fetched in list order through a small window and written
    // straight into place, with the running total checked at every step: a
    // padded or inflated list is refused after at most one chunk too many,
    // never after the whole list has been downloaded.
    const order: string[] = [];
    const seen = new Set<string>();
    for (const id of ids) if (!seen.has(id) && !have.has(id)) (seen.add(id), order.push(id));
    const pending = new Map<string, Promise<Uint8Array>>();
    let next = 0;
    const window = Math.max(1, Math.min(this.cfg.parallel, 4));
    const pump = () => {
      while (next < order.length && pending.size < window) {
        const id = order[next++];
        const p = this.fetchBlob(id);
        p.catch(() => undefined);
        pending.set(id, p);
      }
    };
    const out = new Uint8Array(size);
    const placed = new Map<string, [number, number]>();
    let off = 0;
    for (let i = 0; i < ids.length; i++) {
      const id = ids[i];
      const room = size - off;
      if (room <= 0) throw new Error(`chunks of op ${op.seq} exceed the ${size} bytes its metadata names`);
      let part: Uint8Array;
      const at = placed.get(id);
      if (at) part = out.subarray(at[0], at[0] + at[1]);
      else if (have.has(id)) part = have.get(id)!;
      else {
        pump();
        const ct = await pending.get(id)!;
        pending.delete(id);
        part = await this.decryptFetched(id, ct, Math.min(CHUNK_MAX, room));
        pump();
      }
      if (part.length > room) throw new Error(`chunks of op ${op.seq} exceed the ${size} bytes its metadata names`);
      if (i < ids.length - 1 && part.length <= CHUNK_MIN) throw new Error(`op ${op.seq}: chunk ${i} is ${part.length} bytes, too short for its place in the list`);
      if (!at) placed.set(id, [off, part.length]);
      out.set(part, off);
      off += part.length;
    }
    if (off !== size) throw new Error(`chunks of op ${op.seq} add up to ${off} bytes but the metadata says ${size}`);
    if ((await this.vc.blobId(out)) !== blobId) throw new Error(`chunks of op ${op.seq} do not reassemble to the content its metadata names`);
    return out;
  }

  /**
   * The content a merge needs as its base: the version this device last
   * synced (`hash`). One blob for an ordinary file; a chunked version has no
   * blob under its id, so it is found in the path's history and read like
   * any chunked download.
   */
  private async baseContent(logical: string, hash: string): Promise<Uint8Array> {
    try {
      return await this.vc.decryptBlob(hash, await this.fetchBlob(hash));
    } catch (err) {
      if (!(err instanceof HttpError && err.status === 404)) throw err;
    }
    const ops = await this.client.history(this.cfg.vaultId, await this.vc.pathId(logical));
    const listed = ops.find((o) => o.blob_id === hash && (o.chunks?.length || o.chunked));
    if (!listed) throw new Error(`the base version of ${logical} is no longer on the server`);
    const op = await this.full(listed);
    const meta = await this.vc.decryptMeta(op.path_id, fromB64(op.meta_enc));
    if (meta.path.normalize("NFC") !== logical || (meta.blob !== undefined && meta.blob !== op.blob_id)) throw new Error(`the base version of ${logical} has an inconsistent record`);
    return this.fetchContent(op, meta);
  }

  /**
   * What the conflict review dialog needs to know about a file named like a
   * conflict copy: whether this device made it, who wrote the version here,
   * and whether the file it claims to belong to is one sync tracks (only
   * then does "keep the other version" leave the old content in history).
   */
  conflictInfo(devPath: string): { own: boolean; by: string | null; target: string | null; targetSynced: boolean } {
    const logical = this.logical(devPath);
    const origin = conflictOrigin(devPath);
    const targetLogical = origin ? this.logical(origin.original) : null;
    const t = targetLogical ? this.state.files[targetLogical] : undefined;
    return {
      own: Boolean(this.state.siblings?.[logical]),
      by: this.state.files[logical]?.by ?? null,
      target: origin?.original ?? null,
      targetSynced: Boolean(targetLogical && t && t.hash !== null && !t.excluded && !this.excluded(targetLogical)),
    };
  }

  /** The content of one version from the op log (the history command), chunked or not, verified like any download. */
  async versionBytes(op: WireOp): Promise<Uint8Array> {
    if (!op.blob_id) throw new Error("that version is a deletion");
    const meta = await this.vc.decryptMeta(op.path_id, fromB64(op.meta_enc));
    if (meta.blob !== undefined && meta.blob !== op.blob_id) throw new Error("that version's record is inconsistent");
    if (this.state.ceiling !== undefined && meta.size >= this.state.ceiling) throw new Error("that version is too large for this device to load");
    return this.fetchContent(await this.full(op), meta);
  }

  /** Download (if needed), decrypt, verify, and write a remote put to disk. */
  private async writeRemote(logical: string, op: WireOp, meta: FileMeta, blobs?: BlobCache, seen?: FileStat | null): Promise<void> {
    const devPath = this.device(logical);
    const blobId = op.blob_id!;
    let plain: Uint8Array;
    const local = this.localPlain.get(blobId);
    if (local && local.length === meta.size) {
      // Same content already on this device under another name: no download.
      plain = local;
    } else {
      plain = await this.fetchContent(op, meta, blobs, devPath);
    }
    // The metadata's size is authenticated; the blob's identity is a keyed
    // hash of its plaintext. A mismatch means the op was re-pointed at
    // another blob (or the metadata was forged by a key holder); either way
    // the file must not be written.
    if (meta.size !== plain.length) throw new Error(`blob ${blobId} is ${plain.length} bytes but the metadata says ${meta.size}`);
    // The decision was taken from `seen`; the download above took time. If
    // the file is not as it was, someone wrote it meanwhile: do not overwrite.
    if (seen !== undefined) {
      if (!sameStat(seen, await this.fs.stat(devPath))) throw new ConcurrentLocalEdit(devPath);
    }
    const mtime = Math.floor(meta.mtime || Date.now());
    this.state.inflight[logical] = { blob: blobId, seq: op.seq, size: plain.length, mtime };
    await this.flushState();
    await this.writeUnlessChanged(logical, devPath, plain, mtime, seen);
    const st = (await this.fs.stat(devPath)) ?? { path: devPath, size: plain.length, mtime };
    delete this.state.inflight[logical];
    this.busyReported.delete(logical);
    this.state.files[logical] = { hash: blobId, seq: op.seq, at: op.created_at, size: st.size, mtime: st.mtime, by: op.device_id };
    // Another device's version of a copy this device made is theirs now.
    if (this.state.siblings && op.device_id !== this.cfg.deviceId) delete this.state.siblings[logical];
    this.dirty.delete(logical);
    this.scheduleSave();
    this.hooks.afterApply?.(devPath, "put");
  }

  /**
   * The write that follows an intent record. Saving that record took time
   * too, so the file is checked once more by the filesystem itself, at the
   * last moment it can; a refusal means nothing was written, and the record
   * goes.
   */
  private async writeUnlessChanged(logical: string, devPath: string, data: Uint8Array, mtime: number, seen: FileStat | null | undefined): Promise<void> {
    try {
      await this.fs.write(devPath, data, mtime, seen);
    } catch (e) {
      if (e instanceof ConcurrentLocalEdit) {
        // Saved at once: left in the state file, the record would have the
        // next start take the save that caused this refusal for torn bytes.
        delete this.state.inflight[logical];
        await this.flushState();
      }
      throw e;
    }
  }

  // ----- conflicts -----

  /**
   * Local bytes differ from both our base and the remote head (DESIGN.md §6.6).
   * 1. identical → converge. 2. text with a readable base → diff3 / JSON merge,
   * write merged, leave dirty so it uploads on top of the head. 3. otherwise
   * sibling copy of the local bytes, head applied to the path.
   */
  private async resolveConflict(
    logical: string,
    local: Uint8Array,
    localHash: string,
    head: WireOp,
    meta: FileMeta,
    blobs?: BlobCache,
    seen?: FileStat | null,
  ): Promise<void> {
    // Decided from `seen` (the stat the local bytes were read under); if the
    // file is not as it was, those bytes are stale and nothing may be
    // written on their strength, not even the sibling.
    const devPath = this.device(logical);
    const unchanged = async () => {
      if (seen !== undefined && !sameStat(seen, await this.fs.stat(devPath))) throw new ConcurrentLocalEdit(logical);
    };
    await unchanged();
    const e = this.state.files[logical];
    if (head.blob_id === localHash) {
      this.state.files[logical] = { hash: localHash, seq: head.seq, at: head.created_at, size: local.length, mtime: e?.mtime ?? Date.now() };
      this.dirty.delete(logical);
      this.scheduleSave();
      return;
    }
    if (head.blob_id === null) {
      // Remote delete vs local edit: keep local, rebase on the tombstone.
      this.state.files[logical] = { hash: null, seq: head.seq, at: head.created_at, size: 0, mtime: 0 };
      this.markDirty(logical);
      return;
    }
    // Try a three-way merge against the exact base we synced.
    if (e?.hash && isTextPath(logical)) {
      try {
        const [base, remote] = await Promise.all([
          this.baseContent(logical, e.hash),
          this.fetchContent(head, meta, blobs),
        ]);
        const m = isJsonPath(logical) && isConfigLogical(logical) ? mergeJson(base, local, remote) : mergeText(base, local, remote);
        if (m.merged) {
          const mergedHash = await this.vc.blobId(m.merged);
          // The two downloads above took time, and an editor saves every
          // couple of seconds: the merge was computed from `local`, and if
          // the file has moved on, writing it would undo that save (found on
          // a phone, 2026-12-08: text typed during the download vanished).
          await unchanged();
          // Settings both sides changed: the head's values are used, so this
          // device's version is put aside first, whole.
          const sibDev = m.ok ? null : await this.saveSibling(logical, local);
          const mtime = Date.now();
          this.state.inflight[logical] = { blob: mergedHash, seq: head.seq, size: m.merged.length, mtime, from: localHash };
          await this.flushState();
          await this.writeUnlessChanged(logical, devPath, m.merged, mtime, seen);
          delete this.state.inflight[logical];
          // Base is now the head; disk holds the merge, which is dirty and uploads next.
          this.state.files[logical] = { hash: head.blob_id, seq: head.seq, at: head.created_at, size: -1, mtime: -1 };
          this.markDirty(logical);
          if (sibDev === null) this.log("info", `merged concurrent edits of ${devPath}`);
          else {
            this.log("warn", `merged ${devPath}, but some settings were changed on both sides; local version saved as ${sibDev}`);
            this.hooks.onConflict?.(devPath, sibDev);
          }
          this.hooks.afterApply?.(devPath, "put");
          return;
        }
      } catch (err) {
        if (err instanceof ConcurrentLocalEdit) throw err;
        this.log("warn", `three-way merge unavailable for ${devPath}`, err);
      }
    }
    // Sibling copy, then apply the head. Not from stale bytes: a copy of a
    // version the file has already left would go up as a conflict nobody had.
    await unchanged();
    const sibDev = await this.saveSibling(logical, local);
    await this.writeRemote(logical, head, meta, blobs, seen);
    this.log("warn", `conflict on ${devPath}; local version saved as ${sibDev}`);
    this.hooks.onConflict?.(devPath, sibDev);
  }

  /** Write this device's version beside the file as a conflict copy. Returns its device path. */
  private async saveSibling(logical: string, local: Uint8Array): Promise<string> {
    const sibLogical = await this.siblingFor(logical, local);
    const own = (this.state.siblings ??= {});
    own[sibLogical] = Date.now();
    for (const k of Object.keys(own).slice(0, Math.max(0, Object.keys(own).length - 500))) delete own[k];
    const sibDev = this.device(sibLogical);
    await this.fs.write(sibDev, local, Date.now());
    this.markDirty(sibLogical);
    return sibDev;
  }

  /**
   * A sibling name that does not clobber an earlier conflict copy: the
   * stamp has minute resolution, and two conflicts on one file within a
   * minute are not rare when two devices are being used at once. An
   * existing copy with identical bytes (the same conflict resolved twice,
   * e.g. after an interrupted apply) is reused rather than duplicated.
   */
  private async siblingFor(logical: string, local: Uint8Array): Promise<string> {
    const now = new Date();
    for (let n = 1; n < 10_000; n++) {
      const sib = conflictPath(logical, this.cfg.deviceName, now, n);
      const st = await this.fs.stat(this.device(sib));
      if (!st) return sib;
      if (st.size === local.length && bytesEqual(await this.fs.read(this.device(sib)), local)) return sib;
    }
    throw new Error(`too many conflict copies of ${logical}`);
  }

  // ----- push -----

  private async push(): Promise<void> {
    for (let round = 0; round < 5 && this.dirty.size > 0 && !this.stopped; round++) {
      const paths = [...this.dirty];
      type Pending = { logical: string; op: OpInput; bytes?: Uint8Array; st?: FileStat };
      const pending: Pending[] = [];
      for (const logical of paths) {
        if (this.excluded(logical)) {
          this.dirty.delete(logical);
          continue;
        }
        const p = await this.withLock(logical, () => this.prepareLocalOp(logical));
        if (p) pending.push(p);
        else this.dirty.delete(logical);
      }
      if (pending.length === 0) break;
      // Deletes before puts, so a rename reaches other devices as "old name
      // gone, then new name" in that order (see applyBatch).
      pending.sort((x, y) => Number(x.op.blob_id !== null) - Number(y.op.blob_id !== null));
      // Upload missing blobs first (server enforces blobs-before-ops).
      const byBlob = new Map<string, Uint8Array>(); // push side: bytes we read ourselves
      for (const p of pending) {
        if (!p.op.blob_id || !p.bytes) continue;
        const c = await this.chunksOf(p.bytes);
        if (c) {
          // A large file: its chunks are the blobs; nothing is stored under the whole file's id.
          p.op.chunks = c.ids;
          c.ids.forEach((id, i) => byBlob.set(id, c.parts[i]));
        } else byBlob.set(p.op.blob_id, p.bytes);
      }
      const missing = await this.client.missingBlobs(this.cfg.vaultId, [...byBlob.keys()]);
      let done = 0;
      const upload = async (id: string) => {
        const ct = await this.vc.encryptBlob(id, byBlob.get(id)!, { compress: this.cfg.compress, pad: this.cfg.pad });
        await this.client.putBlob(this.cfg.vaultId, id, ct);
        this.setStatus({ progress: { done: ++done, total: missing.length } });
      };
      // A note is one round trip to the server and almost no bytes, so over
      // a real network a first upload is bounded by how many requests are in
      // flight, not by bandwidth: small blobs go three times as wide (they
      // share one HTTP/2 connection). Large ones keep the narrow pool, which
      // bounds memory and does not starve the link.
      const SMALL = 256 * 1024;
      const small = missing.filter((id) => byBlob.get(id)!.length <= SMALL);
      const large = missing.filter((id) => byBlob.get(id)!.length > SMALL);
      await this.parallel(small, upload, this.cfg.parallel * 3);
      await this.parallel(large, upload);
      this.setStatus({ progress: undefined });
      // Post ops in chunks.
      for (let i = 0; i < pending.length; i += 200) {
        const chunk = pending.slice(i, i + 200);
        const posted = (this.state.posted ??= {});
        for (const p of chunk) posted[p.logical] = p.op.op_id;
        await this.flushState();
        const res = await this.client.postOps(this.cfg.vaultId, chunk.map((p) => p.op));
        for (let j = 0; j < chunk.length; j++) {
          const p = chunk[j];
          const r = res.results[j];
          await this.withLock(p.logical, async () => {
            // Answered, and about to be settled. One by one: if settling an
            // earlier op of this chunk fails, the later ones were accepted
            // all the same and are still unread answers.
            delete posted[p.logical];
            try {
              await this.settle(p, r);
            } catch (e) {
              // A head we cannot read (garbage blob) must not turn every
              // sync red: leave the path dirty, report once, carry on.
              if (e instanceof NetworkError || (e instanceof HttpError && e.transient)) throw e;
              this.log("error", `could not settle ${p.logical} against the server head; will retry after the next change`, e);
              this.hooks.onSkipped?.(this.device(p.logical), String((e as Error).message ?? e));
              this.dirty.delete(p.logical);
            }
          });
        }
        if (res.cursor > this.state.cursor) {
          // Other devices' ops may have landed; a pull will fetch them. Do not skip them.
        }
      }
      this.scheduleSave();
    }
    this.setStatus({});
  }

  /** Apply one post result to local state: accepted, conflicting, or rejected. */
  private async settle(p: { logical: string; op: OpInput; bytes?: Uint8Array; st?: FileStat }, r: OpResult): Promise<void> {
    if (r.seq && !r.conflict && !r.error) {
      this.state.files[p.logical] = { hash: p.op.blob_id, seq: r.seq, at: r.created_at, size: p.st?.size ?? 0, mtime: p.st?.mtime ?? 0, by: this.cfg.deviceId };
      // The file may have been saved again between prepareLocalOp and here
      // (an editor autosaves every couple of seconds; a push is a network
      // round trip). The watcher's markDirty for that save was a no-op, as
      // the path was still dirty, so clearing the flag now would drop the
      // edit until the next full scan. Keep it dirty unless the disk still
      // shows what was pushed; the push loop's next round sends the rest.
      const now = await this.fs.stat(this.device(p.logical));
      const same = p.st ? !!now && now.size === p.st.size && now.mtime === p.st.mtime : !now;
      if (same) this.dirty.delete(p.logical);
      // The server's cursor can jump past our own op; keep cursor in step so we do not re-pull it.
      if (r.seq === this.state.cursor + 1) {
        this.state.cursor = r.seq;
        this.state.cursorOp = p.op.op_id;
      }
    } else if (r.conflict) {
      let meta: FileMeta | null = null;
      try {
        meta = await this.vc.decryptMeta(r.conflict.path_id, fromB64(r.conflict.meta_enc));
      } catch (e) {
        this.log("error", `conflict head for ${p.logical} cannot be decrypted; our version will replace it`, e);
      }
      if (meta && this.tooBig(p.logical, r.conflict, meta.size)) {
        // The head is a version this device cannot load. Resolving against it
        // would load it; dropping the edit would lose it (round 16, R2). The
        // edit goes up as a conflict copy instead, like any edit that could
        // not be merged, and the path waits for a later version.
        await this.keepEditBeside(p);
        return;
      }
      // The head the server hands back gets the same checks as a pulled op:
      // its metadata must be ours by path and must name the blob the row
      // carries. An inconsistent (or unreadable) head must lose: rebase our
      // version on it as if it were a tombstone, so the next push supersedes
      // it. (Merely skipping it would leave this path frozen: every honest
      // edit would conflict with the same bad head forever.)
      if (!meta || meta.path.normalize("NFC") !== p.logical || (meta.blob !== undefined && meta.blob !== r.conflict.blob_id)) {
        if (r.conflict.seq > this.state.cursor) {
          // The bad head sits above our cursor: there may be honest versions
          // between what we pulled and it that we have not seen. Rebasing on
          // it now would record its seq as seen and let our push supersede
          // them with no sibling. Leave the file dirty, pull first (the next
          // round resolves those versions as ordinary conflicts and skips the
          // bad row), then push again.
          this.log("info", `conflict head ${r.conflict.seq} for ${p.logical} is unreadable or inconsistent and newer than our cursor ${this.state.cursor}; pulling before resolving`);
          this.dirty.delete(p.logical); // not this push round: the push loop would only retry into the same head
          this.pullFirst.add(p.logical);
          if (this.pullFirstRounds++ < 2) this.wantSync = true; // bounded: a member posting bad heads in a loop cannot keep this sync spinning
          return;
        }
        if (meta) this.log("error", `conflict head for ${p.logical} is inconsistent (path ${meta.path}, blob ${meta.blob ?? "null"} vs ${r.conflict.blob_id ?? "null"}); our version will replace it`);
        this.hooks.onSkipped?.(this.device(p.logical), "the server's record of the other version is inconsistent; yours replaces it");
        // Honest versions may sit beneath the bad head that this device never
        // resolved against (a dirty path is resolved on push, not on pull).
        // Resolve against the newest readable one first, so it survives as a
        // sibling or a merge, then rebase the push on the bad head.
        const honest = await this.newestReadableBelow(p.logical, r.conflict);
        if (honest) {
          if (p.bytes) {
            try {
              await this.guarded(p.logical, honest.op, honest.meta.size, () => this.resolveConflict(p.logical, p.bytes!, p.op.blob_id!, honest.op, honest.meta, undefined, p.st ?? null));
            } catch (e) {
              if (!(e instanceof ConcurrentLocalEdit)) throw e;
              this.markDirty(p.logical);
              return;
            }
          } else {
            await this.applyRemote(p.logical, honest.op, honest.meta, new Map());
          }
          const e = this.state.files[p.logical];
          if (e) {
            this.state.files[p.logical] = { ...e, seq: r.conflict.seq, at: r.conflict.created_at };
            this.markDirty(p.logical);
            return;
          }
        }
        // Rebase on the bad head. For an edit, as a tombstone (our bytes are
        // the file). For a delete, as if the bad head were what we had: the
        // next scan then finds the file gone and pushes the delete against
        // it; a tombstone base would make the delete a no-op and leave the
        // bad row as head for everyone.
        // "What we had" must be non-null for a delete to be pushed even when
        // the bad head is itself a tombstone: prefer the version we really
        // had, else the head's blob, else a sentinel.
        const prev = this.state.files[p.logical]?.hash;
        this.state.files[p.logical] = { hash: p.bytes ? null : (prev ?? r.conflict.blob_id ?? "0".repeat(64)), seq: r.conflict.seq, at: r.conflict.created_at, size: 0, mtime: 0 };
        this.markDirty(p.logical);
        return;
      }
      if (p.bytes) {
        // The bytes we pushed were read at scan time; if the file moved on
        // since (a keystroke saved during the round trip), resolving with
        // them would overwrite that edit. Leave the file dirty instead: the
        // next round re-reads it and resolves against the real head.
        try {
          const head = r.conflict;
          await this.guarded(p.logical, head, meta.size, () => this.resolveConflict(p.logical, p.bytes!, p.op.blob_id!, head, meta, undefined, p.st ?? null));
        } catch (e) {
          if (!(e instanceof ConcurrentLocalEdit)) throw e;
          this.log("info", `${this.device(p.logical)} changed while its push was in flight; resolving next round`);
          this.markDirty(p.logical);
        }
      } else {
        // We tried to delete, but the remote moved on: remote wins, drop the delete.
        await this.applyRemote(p.logical, r.conflict, meta, new Map());
        this.dirty.delete(p.logical);
      }
    } else {
      this.log("error", `op rejected for ${p.logical}: ${r.error}`);
      // Retry next round: the blob is still on its way, our keyring is
      // behind the server's epoch window (the next pull adopts the new epoch
      // and the push re-encrypts), or the header and meta_epoch disagreed
      // (a rotation raced the op builder; the rebuilt op is consistent).
      // Anything else is final for these bytes.
      if (/blob not uploaded|min_epoch|header/.test(r.error ?? "")) return;
      this.dirty.delete(p.logical);
    }
  }


  /**
   * Re-upload a file's current bytes, replacing whatever the server holds
   * under that blob id, and post a fresh op so every device fetches it
   * again. The repair for "could not apply the latest version of X":
   * the author's normal push would see the id as already present and
   * upload nothing.
   */
  async reupload(devPath: string): Promise<void> {
    const logical = this.logical(devPath);
    await this.withLock(logical, async () => {
      const st = await this.fs.stat(devPath);
      if (!st) throw new Error(`${devPath} does not exist`);
      const { bytes, hash } = await this.hashFile(devPath);
      const c = await this.chunksOf(bytes);
      const blobsToPut: [string, Uint8Array][] = c ? c.ids.map((id, i) => [id, c.parts[i]] as [string, Uint8Array]) : [[hash, bytes]];
      for (const [id, part] of new Map(blobsToPut)) {
        const ct = await this.vc.encryptBlob(id, part, { compress: this.cfg.compress, pad: this.cfg.pad });
        await this.client.putBlob(this.cfg.vaultId, id, ct, { replace: true });
      }
      const pathId = await this.vc.pathId(logical);
      const e = this.state.files[logical];
      const meta: FileMeta = { path: logical, mtime: st.mtime, size: st.size, blob: hash };
      // The epoch is read once and sealed into both the header and meta_epoch:
      // a rotation landing inside encryptMeta must not split the two (the
      // server refuses such a row; before 0.1.13 it stored a row no device
      // could read once that epoch was pruned).
      const epoch = this.vc.keyring.current;
      const op: OpInput = { op_id: opId(), path_id: pathId, blob_id: hash, meta_enc: await this.vc.encryptMeta(pathId, meta, { epoch }), meta_epoch: epoch, base_seq: e?.seq ?? 0 };
      if (c) op.chunks = c.ids;
      let r = (await this.client.postOps(this.cfg.vaultId, [op])).results[0];
      if (r.conflict) {
        // An explicit repair means "these bytes win": rebase onto the current head once.
        r = (await this.client.postOps(this.cfg.vaultId, [{ ...op, op_id: opId(), base_seq: r.conflict.seq }])).results[0];
      }
      if (!r.seq || r.conflict || r.error) throw new Error(r.error ?? "the file changed elsewhere; sync first, then retry");
      this.state.files[logical] = { hash, seq: r.seq, at: r.created_at, size: st.size, mtime: st.mtime };
      this.dirty.delete(logical);
      if (r.seq === this.state.cursor + 1) {
        this.state.cursor = r.seq;
        this.state.cursorOp = r.op_id;
      }
      this.scheduleSave();
    });
    this.kick(0);
  }

  /** Build the op for a dirty path from what is on disk right now. */
  private async prepareLocalOp(logical: string): Promise<{ logical: string; op: OpInput; bytes?: Uint8Array; st?: FileStat } | null> {
    const devPath = this.device(logical);
    const e = this.state.files[logical];
    const st = await this.fs.stat(devPath);
    const pathId = await this.vc.pathId(logical);
    // Read once: header and meta_epoch must agree even if a rotation lands
    // while encryptMeta is in flight (see reupload).
    const epoch = this.vc.keyring.current;
    if (!st) {
      if (!e || e.hash === null) return null; // nothing to delete
      const meta: FileMeta = { path: logical, mtime: Date.now(), size: 0, blob: null };
      return { logical, op: { op_id: opId(), path_id: pathId, blob_id: null, meta_enc: await this.vc.encryptMeta(pathId, meta, { epoch }), meta_epoch: epoch, base_seq: e.seq } };
    }
    const { bytes, hash } = await this.hashFile(devPath);
    if (e && e.hash === hash && !this.supersede.has(logical)) {
      e.size = st.size;
      e.mtime = st.mtime;
      return null; // unchanged after all
    }
    this.supersede.delete(logical);
    const meta: FileMeta = { path: logical, mtime: st.mtime, size: st.size, blob: hash };
    return {
      logical,
      bytes,
      st,
      op: { op_id: opId(), path_id: pathId, blob_id: hash, meta_enc: await this.vc.encryptMeta(pathId, meta, { epoch }), meta_epoch: epoch, base_seq: e?.seq ?? 0 },
    };
  }

  // ----- live channel -----

  private connectLive(): void {
    if (this.stopped || this.revoked || typeof WebSocket === "undefined") return;
    try {
      const ws = new WebSocket(this.client.liveUrl(this.cfg.vaultId), this.client.liveProtocols());
      this.ws = ws;
      ws.onopen = () => {
        this.wsBackoff = 1000;
        this.wsLastMessage = Date.now();
        this.kick(0);
      };
      ws.onmessage = (ev) => {
        this.wsLastMessage = Date.now();
        try {
          const h = JSON.parse(String(ev.data)) as { seq: number; epoch: number };
          if (h.seq > this.state.cursor || h.epoch !== this.vc.keyring.current) this.kick(0);
        } catch {
          /* ignore */
        }
      };
      ws.onclose = ws.onerror = () => {
        if (this.ws !== ws) return;
        this.ws = null;
        if (this.stopped) return;
        setTimeout(() => this.connectLive(), this.wsBackoff);
        this.wsBackoff = Math.min(60_000, this.wsBackoff * 2);
      };
    } catch (e) {
      this.log("warn", "websocket unavailable; polling", e);
    }
  }

  /** Call on app resume / network online: reconnect and sync now. */
  resume(): void {
    if (this.stopped) return;
    if (!this.ws && !this.cfg.noLive) this.connectLive();
    this.kick(0);
  }

  // ----- introspection -----

  /** Paths of conflict siblings known to this device (for the "Show conflicts" command). */
  conflictFiles(): string[] {
    return Object.keys(this.state.files)
      .filter((p) => this.state.files[p].hash !== null && / \(conflict /.test(p))
      .map((p) => this.device(p));
  }
}

function opId(): string {
  const b = new Uint8Array(12);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export { bytesEqual };
