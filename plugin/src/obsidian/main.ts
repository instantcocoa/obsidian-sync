/**
 * obsync — Obsidian plugin entry point.
 *
 * Wires the platform-free engine (src/core) to Obsidian: filesystem, state
 * file, settings, commands, status bar, lifecycle events, and the config-dir
 * post-write hooks. Keys and the device token live in this plugin's
 * data.json, which the default exclusions keep out of sync.
 */
import { parseInviteLink, parseCreateLink, isCreateLink } from "../core/crypto";
import { installDoubledReturnGuard } from "./ios-return";
import { MarkdownView, Notice, Plugin, Platform, type App } from "obsidian";
import { Engine, type EngineConfig, type Status } from "../core/engine";
import type { VaultInfo } from "../core/transport";
import { DEFAULT_EXCLUSIONS, CONFIG_TOKEN } from "../core/paths";
import {
  createCheckpoint,
  createInviteLink,
  createVault,
  joinWithLink,
  joinWithPassphrase,
  listCheckpoints,
  listDevices,
  openSession,
  removeDevice,
  setRecoveryPassphrase,
  syncIdentityKeys,
  type Identity,
  type Session,
  ensureOwnName,
  renameOwnDevice,
} from "../core/admin";
import { ObsidianFS, ObsidianStateStore } from "./obsidian-fs";
import { ConfigHooks } from "./hooks";
import { ObsyncSettingTab } from "./settings";
import { ConflictModal, ConfirmModal, ListModal, PromptModal, ShowSecretModal, InviteModal, confirmPlainHttp } from "./modals";
import { deriveWrapKeyFromPin, newWrapKey, open as openKeystore, seal as sealKeystore, type ProtectionMethod, type SealedKeystore } from "../core/keystore";
import { fromB64, hex, randomBytes } from "../core/encoding";
import { nativeSecretHas, promptTouchId, safeStorageAvailable, safeUnwrap, safeWrap, secretDrop, secretGet, secretId, secretPut, secretStorageAvailable, touchIdAvailable } from "./protection";

interface Protection {
  method: ProtectionMethod;
  /** macOS: require Touch ID before unwrapping (method "safe" only). */
  touchId: boolean;
  /** method "safe": the random wrapping key, encrypted by the OS keychain (base64). */
  safeWrap?: string;
  /** method "secret": the id under which Obsidian's secret storage (the device keychain on a phone) holds the random wrapping key. */
  secretId?: string;
  /**
   * method "secret", until a later launch has read the wrapping key back
   * from the keychain: how the keys were stored before the switch, kept so
   * a keychain write that never landed cannot cost the device its keys.
   */
  fallback?: { method: ProtectionMethod; identity?: Identity | null; sealed?: SealedKeystore | null };
  /**
   * method "secret", set while the keychain write is unconfirmed. `nonce`
   * identifies the JavaScript context that wrote it: a plugin reload in the
   * same context reads Obsidian's in-memory copy, which proves nothing, so
   * only a new context (a real relaunch) or a direct native read confirms.
   */
  pending?: { nonce: string };
}

/** Per JavaScript context: survives a plugin reload, not an app relaunch. */
const CONTEXT_KEY = "__obsyncSecretContext";
function contextNonce(): string {
  const g = globalThis as Record<string, unknown>;
  if (typeof g[CONTEXT_KEY] !== "string") g[CONTEXT_KEY] = hex(randomBytes(8));
  return g[CONTEXT_KEY] as string;
}

interface Settings {
  /** Stored in the clear only when protection.method is "none". */
  identity: Identity | null;
  /** Stored instead of `identity` when protection is enabled. */
  sealed: SealedKeystore | null;
  protection: Protection;
  deviceName: string;
  exclusions: string[];
  syncConfig: boolean;
  compress: boolean;
  pad: boolean;
  debounceMs: number;
  /** Show notices for routine sync events (conflicts resolved, synced plugins enabled, settings arriving). Errors and anything that needs a decision are always shown. */
  syncNotices: boolean;
  /** The one-time warning about a second tool mirroring the vault folder has been shown. */
  mirrorWarned: boolean;
  /** Key protection was chosen or offered once (keychain on desktop, PIN on phones). */
  protectionOffered: boolean;
  /** Live device ids as last seen; survives a lost state file so a newcomer is never absorbed silently. */
  knownDevices?: string[];
}

/** Where an unloading instance leaves its engine's stop promise for the next one (see onunload). */
const STOPPING = "__obsyncStopping";
/** The obsidian:// action a scanned invite QR opens. */
const JOIN_ACTION = "obsync-join";
type HandoffGlobal = { [STOPPING]?: Promise<void> };

const DEFAULT_SETTINGS: Settings = {
  identity: null,
  sealed: null,
  protection: { method: "none", touchId: false },
  deviceName: "",
  exclusions: [...DEFAULT_EXCLUSIONS],
  syncConfig: true,
  compress: false,
  pad: false,
  debounceMs: 1500,
  syncNotices: true,
  mirrorWarned: false,
  protectionOffered: false,
};

/**
 * A copied data.json can be attacked offline at GPU speed, so a 4-digit PIN
 * would fall in seconds despite the 600k-iteration KDF. Six characters is the
 * floor; the settings text says to use more.
 */
export const MIN_PIN_LENGTH = 8;

/** Something that tells devices apart by default: the hostname on desktop, the platform on mobile. */
function defaultDeviceName(): string {
  if (Platform.isMobile) return Platform.isIosApp ? "iphone" : "android";
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const host = String((require("os") as { hostname(): string }).hostname() ?? "").split(".")[0].trim();
    if (host) return host;
  } catch {
    /* not Electron */
  }
  return "desktop";
}

export default class ObsyncPlugin extends Plugin {
  override settings: Settings = { ...DEFAULT_SETTINGS };
  engine: Engine | null = null;
  session: Session | null = null;
  /** True when a sealed identity exists but has not been unlocked this session. */
  locked = false;
  private wrapKey: Uint8Array | null = null;
  private statusEl!: HTMLElement;
  private hooks!: ConfigHooks;

  override async onload(): Promise<void> {
    await this.loadSettings();
    // Obsidian for iOS can make two new lines of one Return (see ios-return.ts).
    if (Platform.isIosApp) {
      installDoubledReturnGuard(
        (type, cb) => this.registerDomEvent(document, type, cb, { capture: true }),
        (msg) => console.debug(`obsync: ${msg}`),
      );
    }
    this.hooks = new ConfigHooks(this.app, this.manifest.id, (msg, ms) => this.routineNotice(msg, ms));
    this.statusEl = this.addStatusBarItem();
    this.statusEl.setText("obsync: off");
    // Phones and tablets have no status bar: the ribbon icon carries the
    // state in its label and a tap says it out loud.
    this.ribbonEl = this.addRibbonIcon("refresh-cw", "obsync: off", () => this.cmdStatus());
    this.addCommand({ id: "status", name: "Show sync status", callback: () => this.cmdStatus() });
    this.settingTab = new ObsyncSettingTab(this);
    this.addSettingTab(this.settingTab);

    this.addCommand({ id: "sync-now", name: "Sync now", callback: () => this.engine?.kick(0) });
    this.addCommand({ id: "show-conflicts", name: "Show conflicts", callback: () => this.cmdConflicts() });
    this.addCommand({ id: "invite", name: "Generate invite link for another device", callback: () => this.cmdInvite() });
    this.addCommand({ id: "devices", name: "Manage devices", callback: () => this.cmdDevices() });
    this.addCommand({ id: "set-recovery", name: "Set recovery passphrase", callback: () => this.cmdSetRecovery() });
    this.addCommand({ id: "rotate", name: "Rotate vault keys", callback: () => this.cmdRotate() });
    this.addCommand({ id: "restore", name: "Restore vault to a point in time", callback: () => this.cmdRestore() });
    this.addCommand({ id: "checkpoint", name: "Create checkpoint", callback: () => this.cmdCheckpoint() });
    this.addCommand({ id: "checkpoints", name: "Show checkpoints", callback: () => this.cmdCheckpoints() });
    this.addCommand({ id: "history", name: "Show history for current file", callback: () => this.cmdHistory() });
    this.addCommand({ id: "rebuild", name: "Rebuild local sync state", callback: () => this.engine?.rebuildState() });
    this.addCommand({ id: "reupload", name: "Re-upload current file to the server", callback: () => this.cmdReupload() });
    this.addCommand({ id: "apply-held-deletes", name: "Apply held deletions", callback: () => this.engine?.applyHeldDeletes() });
    this.addCommand({ id: "unlock", name: "Unlock vault keys", callback: () => void this.unlock() });
    this.addCommand({ id: "accept-restore", name: "Accept server restore (after the server was restored from a backup)", callback: () => this.cmdAcceptRestore() });
    this.addCommand({ id: "reset-to-server", name: "Reset this device to the server's copy", callback: () => this.cmdResetToServer() });
    // A scanned invite QR (or a tapped obsidian:// link) lands here. Never
    // let this registration fail the whole plugin load: on a reload (an
    // update through BRAT is a disable/enable) Obsidian has been seen to
    // still hold the previous instance's handler for a moment and throw
    // "already registered", which left the plugin dead until a restart.
    this.registerJoinHandler();

    // Lifecycle: flush edits when a file is opened/closed, resync on resume and reconnect.
    this.registerEvent(this.app.workspace.on("file-open", () => this.engine?.kick(300)));
    this.registerDomEvent(document, "visibilitychange", () => {
      if (document.visibilityState === "visible") this.engine?.resume();
      else void this.engine?.sync();
    });
    this.registerDomEvent(window, "online", () => this.engine?.resume());

    if (this.settings.identity) this.app.workspace.onLayoutReady(() => void this.startEngine());
    else if (this.settings.sealed) {
      this.locked = true;
      this.statusEl.setText("obsync 🔒");
      this.app.workspace.onLayoutReady(() => void this.unlock());
    }
  }

  /**
   * Register the obsidian://obsync-join handler, retrying while a previous
   * instance's registration is still being released, and forcing the stale
   * one out when the app offers a way to.
   */
  private joinHandlerTimer: ReturnType<typeof setTimeout> | null = null;
  private unloaded = false;

  private registerJoinHandler(attempt = 0): void {
    this.joinHandlerTimer = null;
    if (this.unloaded) return; // disabled while a retry was pending: a dead instance must not take the handler
    if (attempt === 0) this.register(() => this.joinHandlerTimer && clearTimeout(this.joinHandlerTimer));
    try {
      this.registerObsidianProtocolHandler(JOIN_ACTION, (params) => void this.joinFromProtocol(String(params.link ?? "")));
    } catch (e) {
      // The previous instance normally releases its handler within a tick
      // (its Component cleanup runs by action name, so registering over it
      // now would only be wiped by that cleanup a moment later). Retry
      // while it does; if it is still held after a second, the old instance
      // is not going to let go: force it out once and take the action.
      // Obsidian keeps the registry on the workspace (undocumented); older
      // builds had it on the app.
      if (attempt === 4) {
        const ws = this.app.workspace as unknown as { unregisterObsidianProtocolHandler?: (action: string) => void };
        const ap = this.app as App & { unregisterObsidianProtocolHandler?: (action: string) => void };
        try {
          if (typeof ws.unregisterObsidianProtocolHandler === "function") ws.unregisterObsidianProtocolHandler(JOIN_ACTION);
          else if (typeof ap.unregisterObsidianProtocolHandler === "function") ap.unregisterObsidianProtocolHandler(JOIN_ACTION);
          else throw new Error("no unregister");
          this.registerJoinHandler(attempt + 1); // the stale one is out: take the action now, not 250 ms later
          return;
        } catch {
          /* no way to force it out: wait for the old instance to release it */
        }
      }
      if (attempt < 10) {
        this.joinHandlerTimer = setTimeout(() => this.registerJoinHandler(attempt + 1), 250);
        return;
      }
      console.warn("obsync: could not register the obsidian://obsync-join handler; invite QR codes will not open until Obsidian restarts", e);
    }
  }

  override async onunload(): Promise<void> {
    this.unloaded = true;
    if (this.joinHandlerTimer) clearTimeout(this.joinHandlerTimer);
    // Obsidian does not wait for this. A reload (or an update) constructs
    // the next instance while this engine is still flushing state.json;
    // leave the stop promise where that instance can wait for it, or its
    // loadState() reads a file mid-rename and the engine never starts.
    const stopping = this.engine?.stop() ?? Promise.resolve();
    this.engine = null;
    (globalThis as HandoffGlobal)[STOPPING] = stopping;
    await stopping;
  }

  // ---------- settings ----------

  async loadSettings(): Promise<void> {
    this.settings = { ...DEFAULT_SETTINGS, ...((await this.loadData()) ?? {}) };
    this.settings.protection = { ...DEFAULT_SETTINGS.protection, ...(this.settings.protection ?? {}) };
    if (!this.settings.deviceName) this.settings.deviceName = defaultDeviceName();
  }

  /**
   * Persist settings. With protection on, the identity is sealed under the
   * in-memory wrapping key and never written in the clear.
   */
  async saveSettings(): Promise<void> {
    const s = this.settings;
    const onDisk: Settings = { ...s };
    if (s.protection.method !== "none" && s.identity) {
      if (!this.wrapKey) throw new Error("key store is locked; cannot save");
      onDisk.sealed = await sealKeystore(s.identity, s.protection.method, this.wrapKey, s.protection.method === "pin" ? this.pinSalt : undefined);
      onDisk.identity = null;
    } else if (s.protection.method === "none") {
      onDisk.sealed = null;
    } else {
      // Locked (protection on, identity not yet unlocked): a settings save
      // must keep the sealed keys exactly as loaded, never erase them.
      onDisk.sealed = s.sealed;
      onDisk.identity = null;
    }
    await this.saveData(onDisk);
  }

  private pinSalt: Uint8Array | undefined;

  // ---------- key protection ----------

  /** What this device can offer in the settings UI. */
  protectionOptions(): { method: ProtectionMethod; label: string; available: boolean }[] {
    return [
      { method: "none", label: "None (keys in data.json, protected only by disk encryption)", available: true },
      { method: "pin", label: "PIN at launch (PBKDF2-wrapped; works everywhere)", available: true },
      { method: "safe", label: "OS keychain (Keychain / DPAPI / libsecret; desktop only)", available: safeStorageAvailable() },
      { method: "secret", label: "Device keychain (iOS Keychain / Android Keystore, through Obsidian)", available: secretStorageAvailable(this.app) },
    ];
  }

  touchIdAvailable(): boolean {
    return touchIdAvailable();
  }

  /**
   * Switch protection method. Requires an unlocked identity. `pin` is the new
   * PIN when method is "pin". Re-seals and saves; the server is not involved.
   */
  async setProtection(method: ProtectionMethod, opts: { pin?: string; touchId?: boolean } = {}): Promise<void> {
    if (!this.settings.identity) throw new Error("not connected");
    const p: Protection = { method, touchId: false };
    const was = this.settings.protection;
    if (was.method === "secret" && was.secretId && method !== "secret") secretDrop(this.app, was.secretId);
    if (method === "pin") {
      if (!opts.pin || opts.pin.length < MIN_PIN_LENGTH) throw new Error(`PIN must be at least ${MIN_PIN_LENGTH} characters`);
      this.pinSalt = randomBytes(16);
      this.wrapKey = await deriveWrapKeyFromPin(opts.pin, this.pinSalt);
    } else if (method === "secret") {
      return this.protectWithSecret(was);
    } else if (method === "safe") {
      if (!safeStorageAvailable()) throw new Error("OS keychain protection is not available on this device (no keychain backend)");
      this.wrapKey = newWrapKey();
      p.safeWrap = safeWrap(this.wrapKey);
      p.touchId = Boolean(opts.touchId) && touchIdAvailable();
    } else {
      this.wrapKey = null;
      this.pinSalt = undefined;
    }
    this.settings.protection = p;
    await this.saveSettings();
  }

  /**
   * Switch to the device keychain. Obsidian's setSecret writes the native
   * item in the background and reports nothing, so the write is confirmed
   * before anything that could open the keys without it is given up:
   *
   * 1. The keys are sealed under a new wrapping key placed in the keychain.
   *    From "none" nothing readable is written to disk at any point.
   * 2. The native item is read back directly (nativeSecretHas). Confirmed:
   *    done. Read and absent after a few seconds: the keychain did not take
   *    it, so the previous protection is put back while the keys are still
   *    in memory, and the caller is told.
   * 3. No way to read it back here: the previous form is kept on disk (from
   *    "none", the keys in the clear, for seconds) and on a phone Obsidian is
   *    restarted once, which re-reads the keychain; the next start of a new
   *    context finds the key and removes the previous form (unlockFromSecret).
   */
  private async protectWithSecret(was: Protection): Promise<void> {
    const s = this.settings;
    const identity = s.identity!;
    if (!secretStorageAvailable(this.app)) throw new Error("the device keychain is not available here (needs Obsidian 1.11.4 or newer on a phone or tablet)");
    const prevKey = this.wrapKey;
    const prevSalt = this.pinSalt;
    const prevSealed = was.method === "secret" ? (was.fallback?.sealed ?? null) : was.method === "none" ? null : await this.sealedNow();
    const p: Protection = { method: "secret", touchId: false, secretId: secretId(identity.vaultId, identity.deviceId), pending: { nonce: contextNonce() } };
    const key = newWrapKey();
    this.wrapKey = key;
    this.pinSalt = undefined;
    secretPut(this.app, p.secretId!, key);
    if (was.method !== "none" && was.method !== "secret") p.fallback = { method: was.method, sealed: prevSealed };
    s.protection = p;
    await this.saveSettings();
    let seen: boolean | null = null;
    for (let i = 0; i < 12; i++) {
      seen = await nativeSecretHas(p.secretId!, hex(key));
      if (seen !== false) break;
      await new Promise((r) => setTimeout(r, 500));
    }
    if (seen === true) {
      delete p.pending;
      delete p.fallback;
      await this.saveSettings();
      return;
    }
    if (seen === false) {
      // Read, and not there: the keychain did not keep it. Back to how it was.
      secretDrop(this.app, p.secretId!);
      s.protection = was.method === "secret" ? { method: "none", touchId: false } : was;
      s.sealed = was.method === "none" || was.method === "secret" ? null : prevSealed;
      this.wrapKey = was.method === "none" || was.method === "secret" ? null : prevKey;
      this.pinSalt = prevSalt;
      await this.saveSettings();
      throw new Error("the device keychain did not keep the vault key, so the previous key protection is still in force");
    }
    // Cannot read the native store from here: keep the previous form until a
    // new context finds the key, and get one soon on a phone.
    if (was.method === "none" || was.method === "secret") p.fallback = { method: "none", identity };
    await this.saveSettings();
    if (Platform.isMobile) this.scheduleConfirmRestart();
  }

  private confirmRestartArmed = false;
  /** Last time Obsidian saved an edit to a note; the confirming restart waits until editing has paused. */
  private lastEdit = 0;

  /** Restart Obsidian once, when sync is idle, so the keychain is re-read from the device (protectWithSecret, step 3). */
  private scheduleConfirmRestart(): void {
    if (this.confirmRestartArmed) return;
    const run = (this.app as unknown as { commands?: { executeCommandById?: (id: string) => boolean } }).commands?.executeCommandById;
    if (typeof run !== "function") return;
    this.confirmRestartArmed = true;
    this.registerEvent(this.app.vault.on("modify", () => (this.lastEdit = Date.now())));
    const t0 = Date.now();
    // "Reload app" does not wait for the editor's pending save, so the
    // restart waits for sync to be idle and for 30 s without a saved edit
    // (Obsidian saves within two seconds of typing). After ten minutes of
    // steady editing it gives up: the next launch confirms just the same.
    // Obsidian saves about two seconds after typing stops, so a note being
    // typed in right now may hold keystrokes the 30 s rule cannot see: never
    // restart while an editor or a text field has the focus.
    const typing = () => {
      const el = document.activeElement;
      return !!el && typeof (el as Element).closest === "function" && !!(el as Element).closest(".cm-editor, input, textarea, [contenteditable='true']");
    };
    const quiet = () => this.engine?.getStatus().phase === "idle" && Date.now() - this.lastEdit > 30_000 && !typing();
    const tick = () => {
      if (this.unloaded || !this.settings.protection.pending) return;
      if (!quiet()) return void (Date.now() - t0 < 600_000 && window.setTimeout(tick, 5000));
      new Notice("obsync: restarting Obsidian in a few seconds, once, to confirm the vault key is in this device's keychain.", 6000);
      window.setTimeout(() => {
        if (!this.unloaded && this.settings.protection.pending && quiet()) run.call((this.app as unknown as { commands: unknown }).commands, "app:reload");
        else if (!this.unloaded && this.settings.protection.pending) window.setTimeout(tick, 5000);
      }, 6000);
    };
    window.setTimeout(tick, 3000);
  }

  /** The keys as they are sealed right now (for the fallback copy kept across a switch to the device keychain). */
  private async sealedNow(): Promise<SealedKeystore | null> {
    const s = this.settings;
    if (s.protection.method === "none" || !s.identity || !this.wrapKey) return s.sealed ?? null;
    return sealKeystore(s.identity, s.protection.method, this.wrapKey, s.protection.method === "pin" ? this.pinSalt : undefined);
  }

  /**
   * Method "secret" at launch. The keychain answers: open with it, and drop
   * the fallback copy now that the write is known to have landed. It does
   * not (the write never landed, the app was reinstalled, the phone was
   * restored without its keychain): go back to the fallback if there is
   * one; otherwise stay locked and say how to get back in. The sealed keys
   * are never erased here.
   */
  private async unlockFromSecret(): Promise<void> {
    const s = this.settings;
    const key = s.protection.secretId ? secretGet(this.app, s.protection.secretId) : null;
    if (key) {
      s.identity = await openKeystore<Identity>(s.sealed!, key);
      this.wrapKey = key;
      if (s.protection.fallback || s.protection.pending) {
        // Confirmed by a direct native read, or by being found in a context
        // other than the one that wrote it (Obsidian loaded it from the
        // device). A plugin reload in the writing context confirms nothing.
        const pend = s.protection.pending;
        const fresh = !pend || pend.nonce !== contextNonce();
        const native = await nativeSecretHas(s.protection.secretId!, hex(key));
        if (native === true || (native === null && fresh)) {
          delete s.protection.fallback;
          delete s.protection.pending;
          await this.saveSettings();
        }
      }
      return;
    }
    const fb = s.protection.fallback;
    if (!fb) throw new Error("the device keychain no longer holds this vault's key (Obsidian reinstalled, or the device restored from a backup). The keys cannot be opened here: leave the vault under Advanced and join again with an invite link or the recovery passphrase");
    // The keychain write never landed. Put things back as they were.
    s.protection = { method: fb.method, touchId: false };
    s.sealed = fb.sealed ?? null;
    if (fb.method === "none") {
      s.identity = fb.identity ?? null;
      this.wrapKey = null;
      await this.saveSettings();
      new Notice("obsync: the device keychain did not keep the vault key, so key protection is off again. Choose a method under Protect keys.", 12000);
      return;
    }
    await this.saveData({ ...s, identity: null });
    new Notice("obsync: the device keychain did not keep the vault key; the previous protection is back in force.", 12000);
    throw new Error("unlock with the previous method");
  }

  /** Unlock a sealed identity (prompting as the method requires) and start the engine. */
  async unlock(): Promise<boolean> {
    const s = this.settings;
    if (s.identity) return true;
    if (!s.sealed) return false;
    try {
      if (s.sealed.method === "secret") {
        await this.unlockFromSecret();
        if (!s.identity) return false;
      } else if (s.sealed.method === "safe") {
        if (s.protection.touchId) await promptTouchId("unlock your obsync vault keys");
        if (!s.protection.safeWrap) throw new Error("keychain entry missing");
        this.wrapKey = safeUnwrap(s.protection.safeWrap);
        s.identity = await openKeystore<Identity>(s.sealed, this.wrapKey);
      } else {
        const v = await PromptModal.ask(this.app, "Unlock obsync", [{ name: "PIN", secret: true }], "Unlock");
        if (!v) return false;
        this.pinSalt = fromB64(s.sealed.salt!);
        const k = await deriveWrapKeyFromPin(v[0], this.pinSalt);
        s.identity = await openKeystore<Identity>(s.sealed, k);
        this.wrapKey = k;
      }
    } catch (e) {
      new Notice(`obsync: ${(e as Error).message}. Use “Unlock vault keys” to try again.`, 8000);
      return false;
    }
    this.locked = false;
    await this.startEngine();
    return true;
  }

  effectiveExclusions(): string[] {
    const ex = [...this.settings.exclusions];
    if (!this.settings.syncConfig) ex.push(`/${CONFIG_TOKEN}/`);
    // Always keep ourselves out, whatever the user typed.
    ex.push(`/${CONFIG_TOKEN}/plugins/${this.manifest.id}/`);
    return ex;
  }

  applyExclusions(): void {
    this.engine?.setExclusions(this.effectiveExclusions());
  }

  // ---------- engine ----------

  /**
   * Extra engine configuration merged last when the engine starts. Not a
   * user setting and never persisted: the test suites use it to flip engine
   * behaviour (for example `adoptConfig`) before a join.
   */
  engineOverrides: Partial<EngineConfig> = {};
  settingTab: ObsyncSettingTab | null = null;

  async startEngine(): Promise<void> {
    if (this.engine || !this.settings.identity) return;
    const prev = (globalThis as HandoffGlobal)[STOPPING];
    if (prev) {
      await prev.catch(() => {});
      delete (globalThis as HandoffGlobal)[STOPPING];
      if (this.engine) return;
    }
    const identity = this.settings.identity;
    this.session = openSession(identity);
    // A name row from 0.1.0, or from before the name key, does not prove
    // this device holds the keys; rewrite it so another device's rotation
    // does not revoke this one. One roster fetch; never blocks the start.
    void ensureOwnName(this.session)
      .then((did) => did && console.info("obsync: rewrote this device's name row in the current format"))
      .catch((e) => console.warn("obsync: could not refresh this device's name row", e));
    const fs = new ObsidianFS(this.app);
    const store = new ObsidianStateStore(this.app, `${this.manifest.dir ?? this.app.vault.configDir + "/plugins/" + this.manifest.id}/state.json`);
    this.engine = new Engine(
      fs,
      store,
      this.session.client,
      this.session.vc,
      {
        vaultId: identity.vaultId,
        deviceId: identity.deviceId,
        deviceName: identity.deviceName,
        privJwk: identity.privJwk,
        exclusions: this.effectiveExclusions(),
        ...(this.settings.knownDevices ? { knownDevices: this.settings.knownDevices } : {}),
        compress: this.settings.compress,
        pad: this.settings.pad,
        debounceMs: this.settings.debounceMs,
        ...this.engineOverrides,
      },
      {
        log: (level, msg, data) => {
          if (level === "debug") return;
          const fn = level === "error" ? console.error : level === "warn" ? console.warn : console.info;
          fn(`obsync: ${msg}`, data ?? "");
        },
        onStatus: (s) => this.renderStatus(s),
        afterApply: (p, k) => this.hooks.afterApply(p, k),
        onEpochRegressed: (from, to) =>
          new Notice(
            `obsync: the server's key epoch went backwards (${from} → ${to}), so sync is paused on this device. That is expected only if the server was just restored from a backup taken before a key rotation: if so, run the command "Accept server restore". If not, rotate the vault keys from a device you trust before accepting anything.`,
            0,
          ),
        onRosterChanged: (ids) => {
          this.settings.knownDevices = ids;
          void this.saveSettings();
        },
        onNewDevices: (ds) =>
          new Notice(
            `obsync: new device${ds.length > 1 ? "s" : ""} joined this vault: ${ds.map((d) => d.name).join(", ")}. If that was not you, open Manage devices and remove it; the keys rotate and it is locked out.`,
            60000,
          ),
        onConflict: (p, sib) => this.routineNotice(`obsync: conflict on ${p}. Your version was saved as ${sib}.`, 10000),
        onSkipped: (p, why) => this.reportSkipped(p, why),
        confirmMassDelete: (paths) =>
          ConfirmModal.ask(
            this.app,
            `Delete ${paths.length} files on all devices?`,
            [
              `${paths.length} files that were synced are no longer in this vault. This can be normal (you deleted a folder) or a sign that the vault folder was moved or unmounted.`,
              `First few: ${paths.slice(0, 5).join(", ")}${paths.length > 5 ? ", …" : ""}`,
              "Cancel to keep them on the other devices; you can apply later with “Apply held deletions”.",
            ],
            "Delete on all devices",
          ),
        onKeysChanged: () => {
          syncIdentityKeys(this.session!);
          this.settings.identity = this.session!.identity;
          void this.saveSettings();
        },
      },
    );
    await this.engine.start();
    void this.warnIfMirrored();
    // Installs from before keys were sealed by default, and a reload that
    // interrupted the seal at enrolment, get the same one-time offer.
    if (!this.settings.protectionOffered) void this.defaultProtection();
    void this.checkVaultAuthority();
  }

  async restartEngine(): Promise<void> {
    await this.engine?.stop();
    this.engine = null;
    await this.startEngine();
  }

  private ribbonEl: HTMLElement | null = null;
  private lastStatus: Status | null = null;
  private lastPhase: Status["phase"] | null = null;

  /** The sync state as a sentence (the ribbon label, the status command, the phone's notices). */
  private statusText(s: Status): string {
    const what = { idle: "up to date", scanning: "checking files", syncing: "syncing", offline: "offline, will retry", error: "stopped" }[s.phase];
    let t = what;
    if (s.progress) t += ` (${s.progress.done} of ${s.progress.total})`;
    else if (s.pending) t += `, ${s.pending} change${s.pending === 1 ? "" : "s"} waiting`;
    if (s.message) t += `: ${s.message}`;
    else if (s.phase === "idle" && s.lastSync) t += `, last sync ${new Date(s.lastSync).toLocaleTimeString()}`;
    return t;
  }

  cmdStatus(): void {
    if (this.locked) return void new Notice("obsync: locked. Run “Unlock vault keys”.", 8000);
    if (!this.engine || !this.lastStatus) return void new Notice("obsync: not connected to a vault. Open Settings → obsync.", 8000);
    const conflicts = this.engine.conflictFiles().length;
    new Notice(`obsync: ${this.statusText(this.lastStatus)}${conflicts ? `. ${conflicts} conflict cop${conflicts === 1 ? "y" : "ies"} to review (command: Show conflicts)` : ""}`, 8000);
  }

  private renderStatus(s: Status): void {
    const icon = { idle: "✓", scanning: "…", syncing: "↕", offline: "⚠ offline", error: "✗" }[s.phase];
    if (s.phase === "error" && s.message === Engine.REMOVED_MESSAGE && !this.removedNoticed) {
      this.removedNoticed = true;
      new Notice(`obsync: ${s.message}`, 15000);
    }
    let txt = `obsync ${icon}`;
    if (s.pending) txt += ` ${s.pending}`;
    if (s.progress) txt += ` ${s.progress.done}/${s.progress.total}`;
    this.statusEl.setText(txt);
    this.statusEl.title = s.message ?? (s.lastSync ? `last sync ${new Date(s.lastSync).toLocaleTimeString()}` : "");
    this.lastStatus = s;
    this.ribbonEl?.setAttribute("aria-label", this.statusText(s));
    this.ribbonEl?.toggleClass("obsync-attention", s.phase === "error" || s.phase === "offline");
    // On a phone a problem would otherwise be invisible: say it once per change of state.
    if (Platform.isMobile && (s.phase === "error" || s.phase === "offline") && this.lastPhase !== s.phase) new Notice(`obsync: ${this.statusText(s)}`, 8000);
    this.lastPhase = s.phase;
  }

  // ---------- enrolment ----------

  private async adopt(session: Session, what: string): Promise<void> {
    this.settings.identity = session.identity;
    this.removedNoticed = false;
    // The roster as it stands at enrolment: later arrivals are news.
    this.settings.knownDevices = (await listDevices(session)).filter((d) => !d.revoked_at).map((d) => d.id);
    await this.saveSettings();
    await this.restartEngine();
    this.routineNotice(`obsync: ${what}. Initial sync running.`);
    await this.defaultProtection();
  }

  /**
   * Seal the keys by default. On desktop the OS keychain costs nothing and
   * needs no prompt. On a phone the only option is a PIN, so it is offered
   * once; "Not now" leaves the keys in data.json, as the settings text says.
   */
  private async defaultProtection(): Promise<void> {
    if (this.settings.protection.method !== "none" || !this.settings.identity) return;
    if (this.settings.protectionOffered) return;
    this.settings.protectionOffered = true;
    await this.saveSettings();
    try {
      if (!Platform.isMobile) {
        if (safeStorageAvailable()) {
          await this.setProtection("safe", { touchId: false });
          this.routineNotice("obsync: vault keys are stored in the OS keychain. Change this under Protect keys.");
        }
        return;
      }
      if (secretStorageAvailable(this.app)) {
        // Obsidian 1.11.4+: the phone's own keychain, no PIN to type.
        try {
          await this.setProtection("secret");
          this.routineNotice("obsync: vault keys are sealed with this device's keychain. Add a PIN instead under Protect keys if you prefer.");
          return;
        } catch (e) {
          // The keychain did not take it: offer the PIN below instead.
          new Notice(`obsync: ${(e as Error).message}.`, 8000);
        }
      }
      const want = await ConfirmModal.ask(
        this.app,
        "Protect the vault keys with a PIN?",
        "Without one, the keys sit in data.json inside this vault's plugin folder, readable by anything that can read the vault: a backup, a computer this phone trusts, another app. A PIN is asked once per launch; eight characters or more. A short all-digit PIN protects a copied file for about a minute against one graphics card, so mix in letters. You can change this later under Protect keys.",
        "Set a PIN",
      );
      if (!want) return;
      const r = await PromptModal.ask(this.app, "Set a PIN", [
        { name: "PIN (8+ characters; letters and digits)", secret: true },
        { name: "Repeat", secret: true },
      ]);
      if (!r) return;
      if (r[0] !== r[1]) throw new Error("PINs differ; set one later under Protect keys");
      await this.setProtection("pin", { pin: r[0] });
    } catch (e) {
      new Notice(`obsync: ${(e as Error).message}`, 8000);
    }
  }

  /**
   * A second tool copying the vault folder copies the keys with it. Say so
   * once, on the evidence the folder gives: the markers such tools leave,
   * or a path under a cloud drive.
   */
  private async warnIfMirrored(): Promise<void> {
    if (this.settings.mirrorWarned || !this.settings.identity) return;
    const ad = this.app.vault.adapter as { exists(p: string): Promise<boolean>; getBasePath?: () => string };
    const found: string[] = [];
    for (const m of [".git", ".dropbox", ".sync", ".stfolder", ".stversions"]) if (await ad.exists(m).catch(() => false)) found.push(m);
    const base = ad.getBasePath?.() ?? "";
    const cloud = /iCloud|Dropbox|OneDrive|Google Drive|Mobile Documents/i.exec(base);
    if (cloud) found.push(cloud[0]);
    if (found.length === 0) return;
    this.settings.mirrorWarned = true;
    await this.saveSettings();
    new Notice(
      `obsync: this vault folder is also handled by ${found.join(", ")}. Anything that copies the folder copies the vault keys in ${this.app.vault.configDir}/plugins/obsync/data.json unless they are protected: see Settings → obsync → Protect keys, or keep that folder out of the other tool.`,
      30000,
    );
  }

  /**
   * The one-way recovery: this device's files become the server's copy,
   * nothing is uploaded, and every local difference is parked under
   * .trash/obsync-reset-<time>/ in the vault. For a device that has drifted
   * (an old laptop, a vault brought over from another sync tool) when the
   * other devices' copy is the one to keep.
   */
  cmdResetToServer(): Promise<void> {
    return this.guard(async () => {
      if (!this.engine) {
        new Notice("obsync: not connected to a vault.", 8000);
        return;
      }
      const ok = await ConfirmModal.ask(
        this.app,
        "Reset this device to the server's copy?",
        [
          "Every file on this device is made identical to the vault on the server. Nothing is uploaded.",
          "Edits made here that the server does not have, and files that exist only here, are moved to .trash/obsync-reset-<time>/ inside this vault, not deleted. Empty that folder once you are sure.",
          "Use this when this device has drifted and the copy on your other devices is the one to keep. For an ordinary resync that keeps local edits, use Rebuild local state instead.",
        ],
        "Reset",
      );
      if (!ok) return;
      const moved = await this.engine.resetToServer();
      new Notice(moved.length ? `obsync: reset done; ${moved.length} local version${moved.length === 1 ? "" : "s"} moved to .trash/obsync-reset-…` : "obsync: reset done; this device already matched the server.", 10000);
    });
  }

  cmdAcceptRestore(): Promise<void> {
    return this.guard(async () => {
      const ok = await ConfirmModal.ask(
        this.app,
        "Accept the server's older key epoch?",
        "Only do this if you restored the server from a backup taken before a key rotation. This device will encrypt new content under the older key again. If you did not restore a backup, the server may be lying: rotate the keys from a device you trust instead.",
        "Accept restore",
      );
      if (!ok) return;
      if (!this.engine?.regressionPending()) {
        new Notice("obsync: nothing to accept; the server has not reported an older key epoch.", 8000);
        return;
      }
      this.engine.acceptServerRestore();
      new Notice("obsync: restore accepted; sync resumes.");
    });
  }

  /** A notice about a routine sync event; silenced by the "Sync notices" setting. Errors and decisions use `new Notice` directly. */
  routineNotice(msg: string, ms?: number): void {
    if (this.settings.syncNotices) new Notice(msg, ms);
  }

  async joinWithLink(link: string): Promise<void> {
    if (!link) throw new Error("paste an invite link first");
    await this.adopt(await joinWithLink(link, this.settings.deviceName), "joined the vault");
  }

  /**
   * `obsidian://obsync-join?link=…` from a scanned QR or a tapped link: an
   * invite (`obsync://join#…`) or a create link (`obsync://create#…`). Any
   * app or web page can open such a URL, so it never acts by itself: it
   * asks, names the server, and refuses while this device is in a vault.
   */
  async joinFromProtocol(link: string): Promise<void> {
    if (this.unloaded) return; // a handler left behind by a disabled instance must do nothing
    const create = isCreateLink(link);
    if (!create && !link.startsWith("obsync://join#")) {
      new Notice("obsync: that is not an invite or create link.");
      return;
    }
    if (this.settings.identity || this.settings.sealed) {
      new Notice("obsync: this device is already in a vault. Leave it first to join or create another.", 8000);
      return;
    }
    let server: string;
    try {
      server = create ? parseCreateLink(link).server : parseInviteLink(link).server;
    } catch {
      new Notice(`obsync: that ${create ? "create" : "invite"} link is malformed.`);
      return;
    }
    const ok = create
      ? await ConfirmModal.ask(this.app, `Create a new vault on ${server}?`, "This device will become the first member of a new, empty vault on that server and upload the current folder to it. Continue only if you made this create link yourself.", "Create")
      : await ConfirmModal.ask(this.app, `Join the vault on ${server}?`, "This device will download the vault into the current folder and start syncing. Continue only if you generated this invite yourself.", "Join");
    if (!ok || !(await confirmPlainHttp(this.app, server))) return;
    await this.guard(() => (create ? this.createVault(link) : this.joinWithLink(link)));
  }

  async joinWithPassphrase(server: string, vaultId: string, passphrase: string): Promise<void> {
    await this.adopt(await joinWithPassphrase(server, vaultId, passphrase, this.settings.deviceName), "joined the vault with the recovery passphrase");
  }

  /** First device of a new vault, from a create link minted on the server or its admin page. */
  async createVault(link: string): Promise<void> {
    await this.adopt(await createVault(link, this.settings.deviceName), "vault created and connected");
  }

  /**
   * A vault from before vault authority existed (DESIGN.md §5.8) accepts no
   * writes until the admin installs the token. Say so, once, with the exact
   * command; the token itself is under Settings → Advanced.
   */
  private authorityNoticed = false;
  /** Server-reported vault authority state as of engine start; undefined until known. */
  vaultHasAuth: boolean | undefined;
  private async checkVaultAuthority(): Promise<void> {
    const s = this.session;
    if (!s) return;
    try {
      const v = await s.client.vault(s.identity.vaultId);
      this.vaultHasAuth = v.has_auth !== false;
      if (v.has_auth !== false || this.authorityNoticed) return;
      this.authorityNoticed = true;
      new Notice("obsync: this vault was created by an older server version and cannot accept changes until its administrator runs the command shown under Settings → obsync → Advanced → Write protection.", 20000);
    } catch {
      /* offline; the sync loop reports that */
    }
  }

  /** Server-side vault state (epoch, has_auth, …). */
  async vaultInfo(): Promise<VaultInfo> {
    const s = this.need();
    return s.client.vault(s.identity.vaultId);
  }

  /** The vault authority token for the current epoch (for `obsync vault auth`). */
  async vaultAuthorityToken(): Promise<string> {
    return this.need().vc.authToken();
  }

  /** Rename this device everywhere: the roster (encrypted) and conflict file names. */
  async renameDevice(name: string): Promise<void> {
    name = name.trim();
    if (!name) throw new Error("device name cannot be empty");
    const s = this.need();
    await renameOwnDevice(s, name);
    this.settings.deviceName = name;
    await this.saveSettings();
    await this.restartEngine();
    new Notice(`obsync: this device is now "${name}".`);
  }

  private removedNoticed = false;

  async leaveVault(): Promise<void> {
    await this.engine?.stop();
    this.engine = null;
    this.session = null;
    this.settings.identity = null;
    this.settings.sealed = null;
    this.settings.protection = { method: "none", touchId: false };
    this.wrapKey = null;
    this.locked = false;
    await this.saveSettings();
    this.statusEl.setText("obsync: off");
    new Notice("obsync: left the vault. Your files stay on disk.");
  }

  // ---------- commands ----------

  private need(): Session {
    if (!this.session) throw new Error("not connected");
    return this.session;
  }

  private async guard(fn: () => Promise<void>): Promise<void> {
    try {
      await fn();
    } catch (e) {
      console.error("obsync", e);
      new Notice(`obsync: ${(e as Error).message}`, 8000);
    }
  }

  /** Mint an invite link (also used by the in-Obsidian tests). */
  inviteLink(): Promise<string> {
    return createInviteLink(this.need());
  }

  /** Set the recovery passphrase without the modal (also used by the in-Obsidian tests). */
  async setRecovery(passphrase: string): Promise<void> {
    await setRecoveryPassphrase(this.need(), passphrase);
  }

  private skipped: { p: string; why: string }[] = [];
  private skippedTimer: ReturnType<typeof setTimeout> | null = null;

  /**
   * One notice per burst, not one per row: a member's thousand bad rows
   * must not become a thousand twelve-second notices on every device. The
   * full list goes to the console.
   */
  private reportSkipped(p: string, why: string): void {
    this.skipped.push({ p, why });
    console.warn(`obsync: could not apply the latest version of ${p}: ${why}`);
    if (this.skippedTimer) return;
    this.skippedTimer = setTimeout(() => {
      this.skippedTimer = null;
      const items = this.skipped.splice(0);
      if (items.length === 1) {
        new Notice(`obsync: could not apply the latest version of ${items[0].p} (${items[0].why}). Your local copy was kept and sync continues; the next change to that file on any device will fix it.`, 12000);
        return;
      }
      const shown = items.slice(0, 3).map((i) => i.p).join(", ");
      new Notice(`obsync: ${items.length} changes could not be applied on this device (${shown}${items.length > 3 ? ", …" : ""}). Local copies were kept and sync continues; the console lists every one and why.`, 12000);
    }, 1500);
  }

  /**
   * A rotation is about to lock out devices that never proved they hold the
   * keys. Say which, and let the person stop it: one of them may be their
   * own old device that has not started since it was enrolled by 0.1.0.
   */
  private confirmUnproven(ids: string[], names: string[]): Promise<boolean> {
    return ConfirmModal.ask(
      this.app,
      `Also revoke ${ids.length} unproven device${ids.length > 1 ? "s" : ""}?`,
      [
        "These devices never proved they hold the vault keys, so the new keys cannot be handed to them; continuing locks them out:",
        ...ids.map((id, i) => `• ${names[i]} (${id.slice(0, 8)}…)`),
        "If one is yours, open Obsidian on it once so it can prove itself, then run this again. Otherwise continue.",
      ],
      "Revoke and continue",
    );
  }

  /** Remove a device: rotate keys and re-encrypt (also used by the in-Obsidian tests). */
  async removeDeviceById(id: string, onProgress?: (done: number) => void): Promise<void> {
    const s = this.need();
    await removeDevice(s, id, (done) => onProgress?.(done), (ids, names) => this.confirmUnproven(ids, names));
    this.settings.identity = s.identity;
    await this.saveSettings();
  }

  /** Decrypted device roster (also used by the in-Obsidian tests). */
  devices(): ReturnType<typeof listDevices> {
    return listDevices(this.need());
  }

  cmdInvite(): Promise<void> {
    return this.guard(async () => {
      const link = await this.inviteLink();
      new InviteModal(this.app, link, `obsidian://${JOIN_ACTION}?link=${encodeURIComponent(link)}`).open();
    });
  }

  cmdDevices(): Promise<void> {
    return this.guard(async () => {
      const s = this.need();
      const devs = await this.devices();
      const counts = new Map<string, number>();
      for (const d of devs) if (!d.revoked_at) counts.set(d.name, (counts.get(d.name) ?? 0) + 1);
      const dup = (name: string) => (counts.get(name) ?? 0) > 1;
      new ListModal(
        this.app,
        "Devices",
        devs
          .filter((d) => !d.revoked_at)
          .map((d) => ({
            label: d.name + (d.isSelf ? " (this device)" : "") + (d.name === "(unnamed)" || d.name === "(unreadable name)" || dup(d.name) ? " ⚠" : ""),
            detail:
              `${d.recovery ? "recovery identity" : "added " + new Date(d.created_at).toLocaleDateString()}${d.last_seen ? ", seen " + new Date(d.last_seen).toLocaleString() : ""}` +
              (d.name === "(unnamed)" || d.name === "(unreadable name)" ? ". It never proved it holds the vault keys: it will be revoked at the next key rotation. Remove it now if you do not recognise it." : "") +
              (dup(d.name) && !d.isSelf ? ". Another device has the same name: make sure both are yours." : ""),
            action:
              d.isSelf || d.recovery
                ? undefined
                : {
                    label: "Remove",
                    warning: true,
                    run: async () => {
                      if (!(await ConfirmModal.ask(this.app, `Remove ${d.name}?`, "The vault keys will be rotated and all data re-encrypted. This can take a while on large vaults and runs in the background.", "Remove and rotate"))) return;
                      new Notice("obsync: rotating keys and re-encrypting…");
                      await this.removeDeviceById(d.id, (done) => this.statusEl.setText(`obsync re-encrypting ${done}`));
                      new Notice("obsync: device removed, re-encryption complete.");
                    },
                  },
          })),
      ).open();
    });
  }

  /** Repair for a file other devices report they cannot apply. */
  cmdReupload(): Promise<void> {
    return this.guard(async () => {
      const f = this.app.workspace.getActiveFile();
      if (!f) throw new Error("no file is open. Open the file you want to re-upload, then run this again");
      if (!this.engine) throw new Error("not connected");
      await this.engine.reupload(f.path);
      new Notice(`obsync: re-uploaded ${f.path}.`);
    });
  }

  cmdSetRecovery(): Promise<void> {
    return this.guard(async () => {
      const v = await PromptModal.ask(
        this.app,
        "Set recovery passphrase",
        [
          { name: "Passphrase (12+ characters)", secret: true },
          { name: "Repeat", secret: true },
        ],
        "Set",
      );
      if (!v) return;
      // Against someone holding the server's database this passphrase is the
      // whole vault, attacked offline at a few thousand guesses a second per
      // GPU: a short password lasts weeks, four random words do not.
      if (v[0].length < 20 && v[0].trim().split(/\s+/).length < 4) throw new Error("use at least four words, or 20 characters");
      if (v[0] !== v[1]) throw new Error("passphrases differ");
      await this.setRecovery(v[0]);
      new Notice("obsync: recovery passphrase set.");
      this.settingTab?.display();
    });
  }

  cmdRotate(): Promise<void> {
    return this.guard(async () => {
      if (!(await ConfirmModal.ask(this.app, "Rotate vault keys?", "New data uses a fresh key and all existing data is re-encrypted. Nothing is removed.", "Rotate"))) return;
      const s = this.need();
      const r = await removeDevice(s, "", (done) => this.statusEl.setText(`obsync re-encrypting ${done}`), (ids, names) => this.confirmUnproven(ids, names));
      this.settings.identity = s.identity;
      await this.saveSettings();
      const skipped = r.skipped.length ? ` ${r.skipped.length} unreadable item(s) were replaced by placeholders; see the console.` : "";
      new Notice(r.resumed ? `obsync: finished the previous rotation's re-encryption; run Rotate keys again for a new epoch.${skipped}` : `obsync: keys rotated.${skipped}`, 10000);
    });
  }

  cmdConflicts(): Promise<void> {
    return this.guard(async () => {
      const files = this.engine?.conflictFiles() ?? [];
      const engine = this.engine!;
      const names = new Map<string, string>();
      try {
        for (const d of await listDevices(this.need())) if (d.name) names.set(d.id, d.id === this.settings.identity?.deviceId ? `${d.name} (this device)` : d.name);
      } catch {
        /* offline: show ids as unknown */
      }
      new ConflictModal(this.app, files, (p) => engine.conflictInfo(p), (id) => names.get(id) ?? null).open();
    });
  }

  cmdRestore(): Promise<void> {
    return this.guard(async () => {
      const v = await PromptModal.ask(this.app, "Restore vault to a point in time", [{ name: "Date and time", placeholder: "2026-10-08 14:30 (local)" }]);
      if (!v) return;
      const t = new Date(v[0].replace(" ", "T"));
      if (Number.isNaN(t.getTime())) throw new Error("could not parse that date");
      if (!(await ConfirmModal.ask(this.app, `Restore to ${t.toLocaleString()}?`, "Every file is set back to its version at that time, as new history. Nothing is lost: you can restore forward again.", "Restore"))) return;
      await this.restoreTo(t.getTime());
    });
  }

  private async restoreTo(to: number | { checkpoint: string }): Promise<void> {
    const s = this.need();
    const r = await s.client.restore(s.identity.vaultId, to);
    new Notice(`obsync: restored ${r.emitted} files${r.skipped_path_ids.length ? `, ${r.skipped_path_ids.length} skipped (content no longer on server)` : ""}.`);
    this.engine?.kick(0);
  }

  /** Put everything this device has on the server, open editors included. */
  private async uploadAll(): Promise<void> {
    if (!this.engine) throw new Error("sync is off on this device");
    for (const leaf of this.app.workspace.getLeavesOfType("markdown")) {
      const v = leaf.view;
      // Obsidian writes a note a moment after the last keystroke. Compare first: saving an unchanged note could touch its date.
      if (v instanceof MarkdownView && v.file && v.getViewData() !== (await this.app.vault.read(v.file))) await v.save();
    }
    await this.engine.uploadAll();
  }

  cmdCheckpoint(): Promise<void> {
    return this.guard(async () => {
      const s = this.need();
      const v = await PromptModal.ask(this.app, "Create checkpoint", [{ name: "Name", placeholder: "Before the big cleanup" }], "Create");
      if (!v) return;
      const wait = new Notice("obsync: uploading changes first…", 0);
      try {
        await this.uploadAll();
        const c = await createCheckpoint(s, v[0]);
        new Notice(`obsync: checkpoint "${c.name}" created. Restore it from Show checkpoints.`);
      } finally {
        wait.hide();
      }
    });
  }

  cmdCheckpoints(): Promise<void> {
    return this.guard(async () => {
      const s = this.need();
      const list = await listCheckpoints(s);
      new ListModal(
        this.app,
        "Checkpoints",
        list.map((c) => ({
          label: c.name,
          detail: new Date(c.createdAt).toLocaleString(),
          actions: [
            {
              label: "Restore",
              run: async () => {
                const body = [
                  "Every file that existed then is set back to its version at that moment, on all your devices. Files created since then stay.",
                  "This is added as new history, so nothing is lost. To be able to come straight back, cancel and create a checkpoint first.",
                ];
                if (!(await ConfirmModal.ask(this.app, `Restore "${c.name}"?`, body, "Restore"))) return;
                await this.uploadAll(); // so what is replaced is in the history
                await this.restoreTo({ checkpoint: c.id });
              },
            },
            {
              label: "Delete",
              warning: true,
              run: async () => {
                const body = "Your files do not change. Old versions that only this checkpoint was keeping are removed from the server at its next cleanup.";
                if (!(await ConfirmModal.ask(this.app, `Delete checkpoint "${c.name}"?`, body, "Delete"))) return;
                await s.client.deleteCheckpoint(s.identity.vaultId, c.id);
                new Notice(`obsync: checkpoint "${c.name}" deleted.`);
              },
            },
          ],
        })),
        "No checkpoints yet. Create one before a big change, and you can bring the whole vault back to it at any time.",
      ).open();
    });
  }

  cmdHistory(): Promise<void> {
    return this.guard(async () => {
      const f = this.app.workspace.getActiveFile();
      if (!f) throw new Error("no active file");
      const s = this.need();
      const ops = await s.client.history(s.identity.vaultId, await s.vc.pathId(f.path));
      new ListModal(
        this.app,
        `History: ${f.path}`,
        ops.sort((a, b) => b.seq - a.seq).map((o) => ({
          label: new Date(o.created_at).toLocaleString(),
          detail: o.blob_id ? `version ${o.seq}` : `deleted (${o.seq})`,
          action: o.blob_id
            ? {
                label: "Save copy",
                run: async () => {
                  const bytes = this.engine ? await this.engine.versionBytes(o) : await s.vc.decryptBlob(o.blob_id!, await s.client.getBlob(s.identity.vaultId, o.blob_id!));
                  const dot = f.path.lastIndexOf(".");
                  const out = (dot > 0 ? f.path.slice(0, dot) : f.path) + ` (version ${o.seq})` + (dot > 0 ? f.path.slice(dot) : "");
                  await this.app.vault.createBinary(out, bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer);
                  new Notice(`obsync: saved ${out}`);
                },
              }
            : undefined,
        })),
      ).open();
    });
  }
}
