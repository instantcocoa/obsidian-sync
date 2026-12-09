/**
 * VaultFS over the Obsidian API.
 *
 * Indexed files (everything Obsidian shows) go through `app.vault` so open
 * editors update and the file index stays coherent. Dot-files and the config
 * dir are invisible to the index and go through `app.vault.adapter`.
 *
 * Lessons baked in (DESIGN.md §1.5): always read bytes with
 * `adapter.readBinary` (`vault.read` strips a BOM), always floor mtimes
 * (Capacitor casts them to a Java long), call the undocumented
 * `adapter.reconcileInternalFile` after writing under the config dir so
 * Obsidian notices.
 */
import { App, TFile, TFolder, normalizePath } from "obsidian";
import { isOsJunk, isSafeDevicePath } from "../core/paths";
import { ConcurrentLocalEdit, sameStat, type FileStat, type VaultFS, type StateStore } from "../core/fs";

type AdapterExt = App["vault"]["adapter"] & {
  reconcileInternalFile?: (path: string) => Promise<void>;
};

export class ObsidianFS implements VaultFS {
  readonly configDir: string;
  private rawHandlers = new Set<(p: string) => void>();

  constructor(private app: App) {
    this.configDir = app.vault.configDir;
  }

  private isDot(path: string): boolean {
    return path.startsWith(".") || path.includes("/.");
  }

  /** Obsidian's adapter does not resolve ".." itself; never pass one through. */
  private checked(path: string): string {
    if (!isSafeDevicePath(path)) throw new Error(`path escapes vault: ${path}`);
    return this.raw.get(path) ?? path;
  }

  /**
   * NFC path -> the name Obsidian actually reports, for files whose on-disk
   * name is not NFC (Linux keeps whatever bytes a Mac wrote). The engine
   * works in NFC; this keeps reads and writes on the existing file.
   */
  private raw = new Map<string, string>();

  private nfc(p: string): string {
    const n = p.normalize("NFC");
    if (n !== p) this.raw.set(n, p);
    return n;
  }

  async list(): Promise<FileStat[]> {
    const out: FileStat[] = [];
    for (const f of this.app.vault.getFiles()) {
      out.push({ path: this.nfc(f.path), size: f.stat.size, mtime: Math.floor(f.stat.mtime) });
    }
    // Dot entries are not indexed. Walk every folder once and descend into
    // dot-folders fully. The config dir is a dot-folder at the root.
    const seen = new Set(out.map((f) => f.path));
    const walkDot = async (dir: string) => {
      let l: { files: string[]; folders: string[] };
      try {
        l = await this.app.vault.adapter.list(dir);
      } catch {
        return;
      }
      for (const f of l.files) {
        const p = this.nfc(normalizePath(f));
        if (seen.has(p)) continue;
        const st = await this.app.vault.adapter.stat(p).catch(() => null);
        if (st?.type === "file") {
          out.push({ path: p, size: st.size, mtime: Math.floor(st.mtime) });
          seen.add(p);
        }
      }
      for (const d of l.folders) await walkDot(normalizePath(d));
    };
    const folders: string[] = [""];
    for (const f of this.app.vault.getAllLoadedFiles()) if (f instanceof TFolder && f.path !== "/") folders.push(f.path);
    for (const dir of folders) {
      let l: { files: string[]; folders: string[] };
      try {
        l = await this.app.vault.adapter.list(dir);
      } catch {
        continue;
      }
      for (const f of l.files) {
        const p = this.nfc(normalizePath(f));
        if (seen.has(p) || !this.isDot(p)) continue;
        const st = await this.app.vault.adapter.stat(p).catch(() => null);
        if (st?.type === "file") {
          out.push({ path: p, size: st.size, mtime: Math.floor(st.mtime) });
          seen.add(p);
        }
      }
      for (const d of l.folders) {
        const p = normalizePath(d);
        if (this.isDot(p)) await walkDot(p);
      }
    }
    return out;
  }

  /** Root-level dot entries only (config dir, .trash, …), recursively. Cheap. */
  async listDot(): Promise<FileStat[]> {
    const out: FileStat[] = [];
    let root: { files: string[]; folders: string[] };
    try {
      root = await this.app.vault.adapter.list("");
    } catch {
      return out;
    }
    const walk = async (dir: string) => {
      let l: { files: string[]; folders: string[] };
      try {
        l = await this.app.vault.adapter.list(dir);
      } catch {
        return;
      }
      for (const f of l.files) {
        const p = this.nfc(normalizePath(f));
        const st = await this.app.vault.adapter.stat(p).catch(() => null);
        if (st?.type === "file") out.push({ path: p, size: st.size, mtime: Math.floor(st.mtime) });
      }
      for (const d of l.folders) await walk(normalizePath(d));
    };
    for (const f of root.files) {
      const p = this.nfc(normalizePath(f));
      if (!p.startsWith(".")) continue;
      const st = await this.app.vault.adapter.stat(p).catch(() => null);
      if (st?.type === "file") out.push({ path: p, size: st.size, mtime: Math.floor(st.mtime) });
    }
    for (const d of root.folders) {
      const p = normalizePath(d);
      if (p.startsWith(".")) await walk(p);
    }
    return out;
  }

  async stat(path: string): Promise<FileStat | null> {
    path = this.raw.get(path) ?? path;
    const f = this.app.vault.getAbstractFileByPath(path);
    if (f instanceof TFile) return { path, size: f.stat.size, mtime: Math.floor(f.stat.mtime) };
    const st = await this.app.vault.adapter.stat(path).catch(() => null);
    if (!st || st.type !== "file") return null;
    // On a case-insensitive volume (Windows, macOS) the adapter answers for
    // "note.md" with the stat of "Note.md". The engine keys files by exact
    // name, so that answer would make a case-only rename look like a new
    // file beside a surviving old one, and a remote case twin look like a
    // local edit of the other file. Only an exact-name entry counts.
    if (!(await this.exactName(path))) return null;
    return { path, size: st.size, mtime: Math.floor(st.mtime) };
  }

  /** Does an entry with exactly this name (case and all) exist in its folder? */
  /**
   * Does the volume answer for any casing of a name (APFS and NTFS by
   * default)? Probed once with the config dir, which always exists.
   */
  private caseInsensitive: Promise<boolean> | null = null;
  private volumeIgnoresCase(): Promise<boolean> {
    if (!this.caseInsensitive) {
      const swapped = this.configDir.replace(/[a-zA-Z]/g, (c) => (c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase()));
      this.caseInsensitive = swapped === this.configDir ? Promise.resolve(false) : this.app.vault.adapter.exists(swapped).catch(() => false);
    }
    return this.caseInsensitive;
  }

  /**
   * A write under a name that the volume resolves to an existing, differently
   * spelled entry would silently replace that entry's bytes. Measured by
   * asking the volume (the adapter answers for the name, yet no entry in the
   * folder is spelled exactly so), never by a folding table: names the
   * volume keeps apart ("café.md" and "cafe.md" on APFS) stay apart here.
   * Refuse, so the engine skips the op and reports it (a case-sensitive
   * device keeps both; this one keeps the first).
   */
  private async refuseCaseClash(path: string): Promise<void> {
    const why = await this.aliasRefusal(path);
    if (why) throw new Error(why);
  }

  /** See VaultFS.aliasRefusal. */
  async aliasRefusal(path: string): Promise<string | null> {
    if (!(await this.volumeIgnoresCase())) return null;
    // Every segment: a folder the volume resolves under another spelling
    // would route the write into that folder's files. The adapter lists a
    // folder's children under the spelling it was asked with, so each level
    // is checked by its own basename against its parent's listing.
    const segs = path.split("/");
    let rel = "";
    for (const [i, seg] of segs.entries()) {
      const want = rel ? `${rel}/${seg}` : seg;
      if (!(await this.app.vault.adapter.exists(want))) return null;
      let names: string[];
      try {
        const l = await this.app.vault.adapter.list(rel);
        names = [...l.files, ...l.folders].map((e) => {
          const p = normalizePath(e);
          return p.slice(p.lastIndexOf("/") + 1);
        });
      } catch {
        return null; // listing failed: let the write decide
      }
      if (!names.includes(seg)) {
        // A differently spelled folder on the way is transient (the engine
        // retries); a differently spelled file at the end is the case twin
        // the engine skips and reports.
        if (i < segs.length - 1) return `"${want}" resolves to a folder spelled differently on this volume; refusing to write through it`;
        return `"${want}" resolves to an entry spelled differently on this volume; refusing to replace it`;
      }
      rel = want;
    }
    return null;
  }

  private async exactName(path: string): Promise<boolean> {
    const i = path.lastIndexOf("/");
    const dir = i < 0 ? "" : path.slice(0, i);
    try {
      const l = await this.app.vault.adapter.list(dir);
      return l.files.some((f) => normalizePath(f) === path);
    } catch {
      return false;
    }
  }

  async read(path: string): Promise<Uint8Array> {
    return new Uint8Array(await this.app.vault.adapter.readBinary(this.raw.get(path) ?? path));
  }

  private async ensureFolder(path: string): Promise<void> {
    const i = path.lastIndexOf("/");
    if (i < 0) return;
    const dir = path.slice(0, i);
    if (this.isDot(dir)) {
      if (!(await this.app.vault.adapter.exists(dir))) await this.app.vault.adapter.mkdir(dir);
      return;
    }
    // Create each level explicitly; createFolder does not promise recursion.
    const parts = dir.split("/");
    for (let i = 1; i <= parts.length; i++) {
      const sub = parts.slice(0, i).join("/");
      if (!this.app.vault.getAbstractFileByPath(sub)) await this.app.vault.createFolder(sub).catch(() => {});
    }
  }

  /**
   * A case-only folder rename arrives as deletes under the old spelling and
   * puts under the new; Obsidian leaves the emptied folder behind, and on a
   * case-insensitive volume the puts would land inside it under the old
   * name. When a parent of `path` exists only under a different casing and
   * is empty, rename it to the requested spelling first.
   */
  private async alignParentSpelling(path: string): Promise<void> {
    if (!(await this.volumeIgnoresCase())) return;
    const segs = path.split("/");
    let rel = "";
    for (const seg of segs.slice(0, -1)) {
      const want = rel ? `${rel}/${seg}` : seg;
      try {
        if (await this.app.vault.adapter.exists(want)) {
          const l = await this.app.vault.adapter.list(rel);
          const folders = l.folders.map((f) => normalizePath(f));
          if (!folders.includes(want)) {
            const twin = folders.find((f) => f.toLowerCase() === want.toLowerCase());
            if (twin) {
              // "Empty": nothing but OS junk (.DS_Store, desktop.ini: never
              // synced, never deleted by sync) and recursively empty folders
              // (Obsidian removes files, not the folders they were in).
              if (await this.emptyExceptJunk(twin)) await this.app.vault.adapter.rename(twin, want);
            }
          }
        }
      } catch {
        /* best effort: the write below decides */
      }
      rel = want;
    }
  }

  private async emptyExceptJunk(folder: string): Promise<boolean> {
    const l = await this.app.vault.adapter.list(folder);
    for (const f of l.files) {
      const p = normalizePath(f);
      if (!isOsJunk(p.slice(p.lastIndexOf("/") + 1))) return false;
    }
    for (const sub of l.folders) if (!(await this.emptyExceptJunk(normalizePath(sub)))) return false;
    return true;
  }

  async write(path: string, data: Uint8Array, mtime: number, seen?: FileStat | null): Promise<void> {
    path = this.checked(path);
    const opts = { mtime: Math.floor(mtime) };
    const buf = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
    await this.alignParentSpelling(path);
    await this.ensureFolder(path);
    if (this.isDot(path)) {
      if (!(await this.exactName(path))) await this.refuseCaseClash(path);
      if (seen !== undefined && !sameStat(seen, await this.stat(path))) throw new ConcurrentLocalEdit(path);
      await this.app.vault.adapter.writeBinary(path, buf, opts);
      await this.verifyWrite(path, buf, opts);
      await (this.app.vault.adapter as AdapterExt).reconcileInternalFile?.(path).catch(() => {});
      return;
    }
    const existing = this.app.vault.getAbstractFileByPath(path);
    if (existing instanceof TFile) {
      // Obsidian keeps a note's stat in memory and updates it when a save
      // has finished. A save still on its way (the editor's autosave is a
      // queued write like ours) has not moved it yet, so a check made now
      // would pass and our bytes would land on top of that save: typed text
      // gone, seen on a phone twice in 40 rounds (2026-12-08). Let such a
      // save finish first; then the check and the call below run with
      // nothing in between.
      const settled = await this.saveSettled(existing);
      if (seen !== undefined && (!settled || !sameStat(seen, existing.stat))) throw new ConcurrentLocalEdit(path);
      await this.app.vault.modifyBinary(existing, buf, opts);
      // The other order: the editor asked for its save while ours was in
      // the queue. Its text was taken before our bytes existed, lands on top
      // of them, and the editor ignores our change because it was saving
      // (seen on the same phone: the other device's edit undone, then a
      // conflict copy). The file now holds an edit of what was there before
      // our write, so the write did not happen as far as the caller is
      // concerned: it decides again from what is on disk.
      const ours = { size: existing.stat.size, mtime: existing.stat.mtime };
      if (seen !== undefined && this.isSaving(existing)) {
        await this.saveSettled(existing);
        if (existing.stat.size !== ours.size || existing.stat.mtime !== ours.mtime) throw new ConcurrentLocalEdit(path);
      }
    } else {
      await this.refuseCaseClash(path);
      if (seen !== undefined && !sameStat(seen, await this.stat(path))) throw new ConcurrentLocalEdit(path);
      await this.app.vault.createBinary(path, buf, opts);
    }
    await this.verifyWrite(path, buf, opts);
  }

  /**
   * Wait until Obsidian is not in the middle of saving `file`; false if it
   * never stopped. Every vault write counts itself in `file.saving` from the
   * moment it is called, and runs on the adapter's one queue (`promise`),
   * updating `file.stat` inside its turn. Obsidian's own Sync waits the same
   * way before it writes a download. Neither field is in the public API:
   * where one is missing this returns true and the write goes ahead as it
   * did before.
   */
  private isSaving(file: TFile): boolean {
    const n = (file as unknown as { saving?: number }).saving;
    return typeof n === "number" && n > 0;
  }

  private async saveSettled(file: TFile): Promise<boolean> {
    for (let i = 0; i < 100; i++) {
      if (!this.isSaving(file)) return true;
      const queue = (this.app.vault.adapter as unknown as { promise?: PromiseLike<unknown> }).promise;
      if (!queue || typeof queue.then !== "function") return true;
      await new Promise<void>((done) => queue.then(() => done(), () => done()));
    }
    return false;
  }

  /**
   * Seen once on Android 14 (Obsidian 1.14.4, recovery-passphrase rejoin): a
   * write returned normally and left a 0-byte file, and the engine recorded
   * the version as applied. The next join turned the empty file into a
   * conflict copy, so nothing was lost, but a silent short write must not
   * count as success. Compare the size the adapter reports with what was
   * written; rewrite once through the adapter; if it still differs, throw so
   * the engine skips and reports this op instead of recording it.
   */
  private async verifyWrite(path: string, buf: ArrayBuffer, opts: { mtime: number }): Promise<void> {
    const size = async () => (await this.app.vault.adapter.stat(path).catch(() => null))?.size;
    if ((await size()) === buf.byteLength) return;
    await this.app.vault.adapter.writeBinary(path, buf, opts);
    const after = await size();
    if (after !== buf.byteLength) throw new Error(`write verification failed for ${path}: wrote ${buf.byteLength} bytes, the adapter reports ${after ?? "no file"}`);
    console.warn(`obsync: ${path} was short after writing; rewritten through the adapter`);
  }

  async remove(path: string): Promise<void> {
    path = this.checked(path);
    const f = this.app.vault.getAbstractFileByPath(path);
    if (f instanceof TFile) {
      // Respects the user's "deleted files" preference (system trash / .trash / permanent).
      await this.app.fileManager.trashFile(f);
      return;
    }
    // Only under exactly this spelling: on a case-insensitive volume the
    // adapter would otherwise remove the differently cased survivor of a rename.
    if ((await this.app.vault.adapter.exists(path)) && (await this.exactName(path))) await this.app.vault.adapter.remove(path);
    await (this.app.vault.adapter as AdapterExt).reconcileInternalFile?.(path).catch(() => {});
  }

  async removeFolderIfEmpty(path: string): Promise<boolean> {
    path = this.checked(path);
    if (!(await this.app.vault.adapter.exists(path))) return true;
    const st = await this.app.vault.adapter.stat(path).catch(() => null);
    if (st?.type !== "folder") return false;
    // Only under exactly this spelling (see remove): on a case-insensitive
    // volume "notes" also answers for the "Notes" a rename just filled.
    const i = path.lastIndexOf("/");
    const siblings = await this.app.vault.adapter.list(i < 0 ? "" : path.slice(0, i));
    if (!siblings.folders.some((f) => normalizePath(f) === path)) return false;
    if (!(await this.emptyExceptJunk(path))) return false;
    const f = this.app.vault.getAbstractFileByPath(path);
    // Through the vault when it knows the folder, so the file explorer
    // updates at once; permanently, since there is nothing in it to trash.
    if (f instanceof TFolder) await this.app.vault.delete(f, true);
    else await this.app.vault.adapter.rmdir(path, true);
    return !(await this.app.vault.adapter.exists(path));
  }

  onChange(cb: (path: string) => void): () => void {
    const v = this.app.vault;
    const refs = [
      v.on("create", (f) => cb(f.path)),
      v.on("modify", (f) => cb(f.path)),
      v.on("delete", (f) => cb(f.path)),
      v.on("rename", (f, old) => {
        cb(old);
        cb(f.path);
      }),
      // Undocumented: fires for adapter-level changes under the config dir
      // (and on reads). The engine treats it as a hint and hashes to decide.
      (v as unknown as { on: (n: string, h: (p: string) => void) => ReturnType<typeof v.on> }).on("raw", (p: string) => {
        if (typeof p === "string") cb(normalizePath(p));
      }),
    ];
    return () => refs.forEach((r) => v.offref(r));
  }
}

/** state.json in the plugin's own folder (excluded from sync by default). */
export class ObsidianStateStore implements StateStore {
  constructor(
    private app: App,
    private file: string,
  ) {}
  /**
   * A save is write tmp → remove → rename, so the file is briefly absent.
   * That window met a reload on both Android and desktop: Obsidian does not
   * await an async onunload, so the next plugin instance loads state while
   * the previous engine's final flush is still running; exists() said yes,
   * read() threw ENOENT, the engine started with an empty state and later
   * saved it over the real one. While the tmp file is there a rename is
   * imminent: wait for it. A tmp file that never goes away (a crash mid-save)
   * is the newest state there is and is used.
   */
  async load(): Promise<string | null> {
    const a = this.app.vault.adapter;
    const tmp = this.file + ".tmp";
    for (let attempt = 0; attempt < 20; attempt++) {
      if (await a.exists(this.file)) {
        try {
          return await a.read(this.file);
        } catch {
          /* removed between exists and read: a save is in flight */
        }
      }
      if (!(await a.exists(tmp))) return null;
      await new Promise((r) => setTimeout(r, 100));
    }
    return (await a.exists(tmp)) ? a.read(tmp).catch(() => null) : null;
  }
  async save(json: string): Promise<void> {
    const a = this.app.vault.adapter;
    const dir = this.file.slice(0, this.file.lastIndexOf("/"));
    if (!(await a.exists(dir))) await a.mkdir(dir);
    await a.write(this.file + ".tmp", json);
    if (await a.exists(this.file)) await a.remove(this.file);
    await a.rename(this.file + ".tmp", this.file);
  }
}
