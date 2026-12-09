/**
 * ObsidianFS.write with the stat a decision was made from: the write is
 * refused, and nothing is written, when the note is no longer as it was.
 * For an indexed note the check reads the stat Obsidian keeps in memory,
 * immediately before modifyBinary. Review of 2026-12-08: the engine's own
 * re-check hid this one from every engine test.
 *
 * "obsidian" is stubbed as in obsidian-fs-write.test.ts.
 */
import { describe, expect, it, vi } from "vitest";

vi.mock("obsidian", () => ({
  TFile: class {},
  TFolder: class {},
  normalizePath: (p: string) => p,
  Notice: class {},
  Platform: { isMobile: true },
}));

import { TFile } from "obsidian";
import { ObsidianFS } from "../src/obsidian/obsidian-fs";
import { ConcurrentLocalEdit } from "../src/core/fs";

const enc = (s: string) => new TextEncoder().encode(s);

function fakeApp() {
  const disk = new Map<string, { data: Uint8Array; mtime: number }>();
  const indexed = new Map<string, TFile>();
  const log: string[] = [];
  const index = (path: string, data: Uint8Array, mtime: number) => {
    const f = (indexed.get(path) ?? new (TFile as unknown as new () => TFile)()) as TFile & { path: string; stat: { size: number; mtime: number } };
    f.path = path;
    f.stat = { size: data.length, mtime, ctime: 0 };
    indexed.set(path, f);
    disk.set(path, { data, mtime });
  };
  const app = {
    vault: {
      configDir: ".obsidian",
      getAbstractFileByPath: (p: string) => indexed.get(p) ?? null,
      createFolder: async () => {},
      createBinary: async (path: string, data: ArrayBuffer, o: { mtime: number }) => {
        log.push(`createBinary:${path}`);
        index(path, new Uint8Array(data), o.mtime);
      },
      modifyBinary: async (f: TFile & { path: string }, data: ArrayBuffer, o: { mtime: number }) => {
        log.push(`modifyBinary:${f.path}`);
        index(f.path, new Uint8Array(data), o.mtime);
      },
      adapter: {
        exists: async (p: string) => disk.has(p) || p === ".obsidian",
        mkdir: async () => {},
        list: async () => ({ files: [...disk.keys()], folders: [".obsidian"] }),
        stat: async (p: string) => (disk.has(p) ? { type: "file", size: disk.get(p)!.data.length, mtime: disk.get(p)!.mtime, ctime: 0 } : null),
        writeBinary: async (path: string, data: ArrayBuffer, o: { mtime: number }) => {
          log.push(`adapter.writeBinary:${path}`);
          disk.set(path, { data: new Uint8Array(data), mtime: o.mtime });
        },
        readBinary: async (p: string) => disk.get(p)!.data.buffer,
      },
    },
  };
  /** The editor saving the note: disk and Obsidian's in-memory stat move together. */
  const editorSaves = (path: string, text: string, mtime: number) => index(path, enc(text), mtime);
  const text = (path: string) => new TextDecoder().decode(disk.get(path)!.data);
  return { app, log, editorSaves, text, disk };
}

describe("ObsidianFS.write refuses when the file is not as the caller last saw it", () => {
  it("an indexed note: written when unchanged, refused after the editor saved (same size or not), nothing written", async () => {
    const f = fakeApp();
    const fs = new ObsidianFS(f.app as never);
    f.editorSaves("Note.md", "one\n", 1000);
    const seen = (await fs.stat("Note.md"))!;
    await fs.write("Note.md", enc("merged\n"), 2000, seen);
    expect(f.text("Note.md")).toBe("merged\n");

    f.editorSaves("Note.md", "typed since\n", 3000);
    f.log.length = 0;
    await expect(fs.write("Note.md", enc("stale merge\n"), 4000, seen)).rejects.toBeInstanceOf(ConcurrentLocalEdit);
    expect(f.text("Note.md")).toBe("typed since\n");
    expect(f.log).toEqual([]);

    // Same size, later mtime (a checkbox toggled).
    const again = (await fs.stat("Note.md"))!;
    f.editorSaves("Note.md", "typed SINCE\n", 3001);
    await expect(fs.write("Note.md", enc("stale merge\n"), 4000, again)).rejects.toBeInstanceOf(ConcurrentLocalEdit);
    expect(f.text("Note.md")).toBe("typed SINCE\n");

    // Without `seen` the write is unconditional, as before.
    await fs.write("Note.md", enc("forced\n"), 5000);
    expect(f.text("Note.md")).toBe("forced\n");
  });

  it("a save by the editor that is still on its way is waited for, then seen: the write is refused", async () => {
    const f = fakeApp();
    const fs = new ObsidianFS(f.app as never);
    f.editorSaves("Note.md", "one\n", 1000);
    const seen = (await fs.stat("Note.md"))!;
    // The editor has called vault.modify: counted on the file at once, the
    // bytes and the new stat arrive when the adapter's queue gets to it.
    const file = f.app.vault.getAbstractFileByPath("Note.md") as unknown as { saving: number };
    file.saving = 1;
    let land!: () => void;
    (f.app.vault.adapter as unknown as { promise: Promise<void> }).promise = new Promise<void>((r) => (land = r)).then(() => {
      f.editorSaves("Note.md", "one\ntyped just now\n", 2000);
      file.saving = 0;
    });
    const write = fs.write("Note.md", enc("from the other device\n"), 3000, seen);
    let done = false;
    void write.then(() => (done = true), () => (done = true));
    await new Promise((r) => setTimeout(r, 20));
    expect(done).toBe(false); // waiting for the save, not writing under it
    expect(f.text("Note.md")).toBe("one\n");
    land();
    await expect(write).rejects.toBeInstanceOf(ConcurrentLocalEdit);
    expect(f.text("Note.md")).toBe("one\ntyped just now\n");
    expect(f.log.filter((l) => l.startsWith("modifyBinary"))).toEqual([]);
  });

  it("a save the editor queued behind our write lands on top of it: reported as not written, so the caller decides again", async () => {
    const f = fakeApp();
    const fs = new ObsidianFS(f.app as never);
    f.editorSaves("Note.md", "one\n", 1000);
    const seen = (await fs.stat("Note.md"))!;
    const file = f.app.vault.getAbstractFileByPath("Note.md") as unknown as { saving: number };
    const adapter = f.app.vault.adapter as unknown as { promise: Promise<void> };
    adapter.promise = Promise.resolve();
    const modify = f.app.vault.modifyBinary;
    f.app.vault.modifyBinary = async (file2, data, o) => {
      await modify(file2, data, o);
      // While our bytes were being written the editor called vault.modify
      // with the text it had before them.
      file.saving = 1;
      adapter.promise = new Promise<void>((r) => setTimeout(r, 10)).then(() => {
        f.editorSaves("Note.md", "one\ntyped just now\n", 4000);
        file.saving = 0;
      });
    };
    await expect(fs.write("Note.md", enc("from the other device\n"), 3000, seen)).rejects.toBeInstanceOf(ConcurrentLocalEdit);
    expect(f.text("Note.md")).toBe("one\ntyped just now\n");
    // The size check that follows a normal write must not have "repaired" the editor's save.
    expect(f.log.filter((l) => l.startsWith("adapter.writeBinary"))).toEqual([]);
  });

  it("a save that never finishes: refused rather than written under; without the internals the write goes ahead", async () => {
    const f = fakeApp();
    const fs = new ObsidianFS(f.app as never);
    f.editorSaves("Note.md", "one\n", 1000);
    const seen = (await fs.stat("Note.md"))!;
    const file = f.app.vault.getAbstractFileByPath("Note.md") as unknown as { saving?: number };
    file.saving = 1;
    (f.app.vault.adapter as unknown as { promise: Promise<void> }).promise = Promise.resolve();
    await expect(fs.write("Note.md", enc("x\n"), 3000, seen)).rejects.toBeInstanceOf(ConcurrentLocalEdit);
    expect(f.text("Note.md")).toBe("one\n");
    // An Obsidian without these fields: as before.
    delete file.saving;
    delete (f.app.vault.adapter as unknown as { promise?: unknown }).promise;
    await fs.write("Note.md", enc("x\n"), 3000, seen);
    expect(f.text("Note.md")).toBe("x\n");
  });

  it("a note decided on as absent: created when still absent, refused when one has appeared", async () => {
    const f = fakeApp();
    const fs = new ObsidianFS(f.app as never);
    await fs.write("New.md", enc("from the server\n"), 1000, null);
    expect(f.text("New.md")).toBe("from the server\n");
    f.editorSaves("Other.md", "just created here\n", 2000);
    await expect(fs.write("Other.md", enc("from the server\n"), 3000, null)).rejects.toBeInstanceOf(ConcurrentLocalEdit);
    expect(f.text("Other.md")).toBe("just created here\n");
  });

  it("a note decided on as present that has since been deleted: refused, not re-created", async () => {
    const f = fakeApp();
    const fs = new ObsidianFS(f.app as never);
    await expect(fs.write("Gone.md", enc("merge\n"), 3000, { path: "Gone.md", size: 4, mtime: 1000 })).rejects.toBeInstanceOf(ConcurrentLocalEdit);
    expect(f.disk.has("Gone.md")).toBe(false);
  });

  it("a config file (written through the adapter): the same rule", async () => {
    const f = fakeApp();
    const fs = new ObsidianFS(f.app as never);
    const p = ".obsidian/app.json";
    await fs.write(p, enc("{}"), 1000, null);
    const seen = (await fs.stat(p))!;
    await fs.write(p, enc('{"a":1}'), 2000, seen);
    expect(f.text(p)).toBe('{"a":1}');
    await expect(fs.write(p, enc('{"b":2}'), 3000, seen)).rejects.toBeInstanceOf(ConcurrentLocalEdit);
    expect(f.text(p)).toBe('{"a":1}');
  });
});
