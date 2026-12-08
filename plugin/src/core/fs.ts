/**
 * The filesystem surface the sync engine needs, and nothing more.
 *
 * Two implementations: `ObsidianFS` (src/obsidian) over app.vault and
 * app.vault.adapter, and `NodeFS` (src/core/node-fs.ts) over a directory,
 * used by the end-to-end tests and usable for a headless CLI. This file
 * must stay free of Node imports: it is bundled into the plugin.
 *
 * Paths are always vault-relative, "/"-separated, NFC-normalised, and never
 * start with "/" or "./". Every byte of a file is opaque to this layer.
 */

export interface FileStat {
  path: string;
  size: number;
  mtime: number; // ms since epoch, integer
}

/**
 * A write refused because the file is no longer as the caller last saw it:
 * someone (the editor, usually) saved it in between. Nothing was written.
 */
export class ConcurrentLocalEdit extends Error {}

/** Is the file still as it was when `seen` was taken (null: still absent)? */
export function sameStat(seen: FileStat | null, now: { size: number; mtime: number } | null): boolean {
  if (seen === null || now === null) return seen === null && now === null;
  return seen.size === now.size && Math.floor(seen.mtime) === Math.floor(now.mtime);
}

export interface VaultFS {
  /** Name of the config directory at the vault root, usually ".obsidian". */
  readonly configDir: string;
  /** Every file in the vault, including dot-files and the config dir. */
  list(): Promise<FileStat[]>;
  /**
   * Optional cheaper listing of only the root-level dot entries (the config
   * dir and siblings like .trash), walked recursively. Used by the periodic
   * dot-file scan, which must not re-list a large vault every 30 s.
   */
  listDot?(): Promise<FileStat[]>;
  stat(path: string): Promise<FileStat | null>;
  read(path: string): Promise<Uint8Array>;
  /**
   * Create or replace, creating parent folders, setting mtime when supported.
   * With `seen` (a stat, or null for "no file"), the write is conditional:
   * if the file is not as it was then, throw ConcurrentLocalEdit and write
   * nothing. The check is made as late as the implementation can, so a save
   * by the editor cannot slip in between a caller's own stat and the write.
   */
  write(path: string, data: Uint8Array, mtime: number, seen?: FileStat | null): Promise<void>;
  /** Remove a file; implementations may move it to a trash. */
  remove(path: string): Promise<void>;
  /**
   * Optional: remove the folder at `path` if it holds nothing but OS junk
   * and (recursively) such folders; true when it is gone afterwards. Folders
   * are not synced, so a folder moved or deleted on one device would
   * otherwise stay behind, empty, on every other one.
   */
  removeFolderIfEmpty?(path: string): Promise<boolean>;
  /**
   * Optional: the reason `write(path)` would be refused because the volume
   * resolves `path`, or a folder on the way to it, to an existing entry
   * spelled differently (see the refusal messages), or null. Lets the engine
   * check a parked op before downloading anything for it.
   */
  aliasRefusal?(path: string): Promise<string | null>;
  /** Change hints. The engine only uses them to schedule a stat+hash. */
  onChange(cb: (path: string) => void): () => void;
}

/** Persistence for the engine's state.json. */
export interface StateStore {
  load(): Promise<string | null>;
  save(json: string): Promise<void>;
}
