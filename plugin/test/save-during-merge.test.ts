/**
 * Found on a phone (2026-12-08) with a second device editing the same note
 * every 0.7 s: text typed a moment earlier vanished, four times in forty
 * rounds. The merge in `resolveConflict` checked the file's stat, then
 * downloaded the base and the other version, then wrote the merge of the
 * bytes it had read before the downloads. The editor's two-second autosave
 * landed in between and was overwritten.
 *
 * Also here: a push the server accepted whose answer never arrived. The
 * next pull delivered this device's own version, and what had been typed
 * since was treated as a concurrent edit of it: a conflict copy of the
 * user's own typing.
 *
 * The later cases come from the review of those two fixes (2026-12-08): the
 * write-time check itself, what a kill leaves behind around a merge's
 * intent record, another device writing on top of the unanswered push, and
 * a chunk of answers only partly settled.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { TestServer, Device } from "./harness";
import { NodeFS } from "../src/core/node-fs";
import { ConcurrentLocalEdit } from "../src/core/fs";
import { createVault, createInviteLink, joinWithLink } from "../src/core/admin";
import { NetworkError } from "../src/core/transport";
import { CONFLICT_RE } from "../src/core/paths";
import { utf8 } from "../src/core/encoding";

let srv: TestServer;
beforeAll(async () => {
  srv = await TestServer.start();
});
afterAll(async () => {
  await srv.stop();
});

async function pair(): Promise<[Device, Device]> {
  const sa = await createVault(await srv.createLink(), "phone");
  const sb = await joinWithLink(await createInviteLink(sa), "laptop");
  return [await new Device("phone", sa).start(), await new Device("laptop", sb).start()];
}

/** Run `during` once, at the moment `dev` downloads the blob of `content` (the merge's base). */
async function whenDownloading(dev: Device, content: string, during: () => Promise<void>): Promise<() => boolean> {
  const id = await dev.session.vc.blobId(utf8(content));
  const client = dev.session.client;
  const get = client.getBlob.bind(client);
  let fired = false;
  client.getBlob = async (v, blob) => {
    if (blob === id && !fired) {
      fired = true;
      await during();
    }
    return get(v, blob);
  };
  return () => fired;
}

const conflictCopies = async (d: Device) => (await d.files()).filter((f) => CONFLICT_RE.test(f));

describe("a save that lands while a merge is downloading", () => {
  const BASE = "title\nline two\nline three\n";

  it("is merged too, not overwritten (other device's version met on pull)", async () => {
    const [a, b] = await pair();
    try {
      await a.write("note.md", BASE);
      await a.sync();
      await b.sync();
      await b.write("note.md", "title\nline two, edited on the laptop\nline three\n");
      await b.sync();
      // The phone has typed something, saved, and keeps typing.
      await a.rawWrite("note.md", utf8("title\nline two\nline three\ntyped on the phone\n"));
      const later = "title\nline two\nline three\ntyped on the phone\nand this a second later\n";
      const fired = await whenDownloading(a, BASE, () => a.rawWrite("note.md", utf8(later)));
      await a.sync();
      await a.sync();
      expect(fired()).toBe(true);
      expect(await a.read("note.md")).toBe("title\nline two, edited on the laptop\nline three\ntyped on the phone\nand this a second later\n");
      expect(await conflictCopies(a)).toEqual([]);
      await b.sync();
      expect(await b.read("note.md")).toBe(await a.read("note.md"));
    } finally {
      await a.cleanup();
      await b.cleanup();
    }
  });

  it("is merged too, not overwritten (other device's version met on push)", async () => {
    const [a, b] = await pair();
    try {
      await a.write("note.md", BASE);
      await a.sync();
      await b.sync();
      await a.rawWrite("note.md", utf8("title\nline two\nline three\ntyped on the phone\n"));
      const later = "title\nline two\nline three\ntyped on the phone\nand this a second later\n";
      // The laptop's version reaches the server between the phone's pull and its push.
      const client = a.session.client;
      const post = client.postOps.bind(client);
      let once = false;
      client.postOps = async (v, ops) => {
        if (!once) {
          once = true;
          await b.write("note.md", "title\nline two, edited on the laptop\nline three\n");
          await b.sync();
        }
        return post(v, ops);
      };
      const fired = await whenDownloading(a, BASE, () => a.rawWrite("note.md", utf8(later)));
      await a.sync();
      await a.sync();
      expect(fired()).toBe(true);
      expect(await a.read("note.md")).toBe("title\nline two, edited on the laptop\nline three\ntyped on the phone\nand this a second later\n");
      expect(await conflictCopies(a)).toEqual([]);
      await b.sync();
      expect(await b.read("note.md")).toBe(await a.read("note.md"));
    } finally {
      await a.cleanup();
      await b.cleanup();
    }
  });

  it("makes one conflict copy, of the newest bytes, when the edits cannot be merged", async () => {
    const [a, b] = await pair();
    try {
      await a.write("note.md", BASE);
      await a.sync();
      await b.sync();
      await b.write("note.md", "title\nline two, the laptop's wording\nline three\n");
      await b.sync();
      await a.rawWrite("note.md", utf8("title\nline two, the phone's wording\nline three\n"));
      const later = "title\nline two, the phone's wording, extended\nline three\n";
      const fired = await whenDownloading(a, BASE, () => a.rawWrite("note.md", utf8(later)));
      await a.sync();
      await a.sync();
      expect(fired()).toBe(true);
      const copies = await conflictCopies(a);
      expect(copies.length).toBe(1);
      expect(await a.read(copies[0])).toBe(later);
      expect(await a.read("note.md")).toBe("title\nline two, the laptop's wording\nline three\n");
    } finally {
      await a.cleanup();
      await b.cleanup();
    }
  });
});

describe("a push the server accepted whose answer was lost", () => {
  for (const restart of [false, true]) {
    it(`does not turn later typing into a conflict with itself${restart ? " (app killed in between)" : ""}`, async () => {
      const [a, b] = await pair();
      try {
        await a.write("note.md", "one\n");
        await a.sync();
        await b.sync();
        await a.rawWrite("note.md", utf8("one\ntwo\n"));
        const client = a.session.client;
        const post = client.postOps.bind(client);
        let armed = true;
        client.postOps = async (v, ops) => {
          const res = await post(v, ops);
          if (armed) {
            armed = false;
            throw new NetworkError(srv.url, new Error("connection lost before the answer"));
          }
          return res;
        };
        await expect(a.sync()).rejects.toThrow(/offline/);
        if (restart) await a.restart({ crash: true });
        // The user keeps typing on the same line: against the old base this
        // overlaps the version the server already has.
        await a.rawWrite("note.md", utf8("one\ntwo, and more on the same line\n"));
        await a.sync();
        await a.sync();
        expect(await conflictCopies(a)).toEqual([]);
        expect(a.conflicts).toEqual([]);
        expect(await a.read("note.md")).toBe("one\ntwo, and more on the same line\n");
        await b.sync();
        expect(await b.read("note.md")).toBe("one\ntwo, and more on the same line\n");
        expect(await conflictCopies(b)).toEqual([]);
      } finally {
        await a.cleanup();
        await b.cleanup();
      }
    });
  }

  it("still pushes a deletion made after the lost answer, instead of bringing the file back", async () => {
    const [a, b] = await pair();
    try {
      await a.write("note.md", "one\n");
      await a.sync();
      await a.rawWrite("note.md", utf8("one\ntwo\n"));
      const client = a.session.client;
      const post = client.postOps.bind(client);
      let armed = true;
      client.postOps = async (v, ops) => {
        const res = await post(v, ops);
        if (armed) {
          armed = false;
          throw new NetworkError(srv.url, new Error("connection lost before the answer"));
        }
        return res;
      };
      await expect(a.sync()).rejects.toThrow(/offline/);
      await a.remove("note.md");
      await a.sync();
      await a.sync();
      expect(await a.exists("note.md")).toBe(false);
      await b.sync();
      expect(await b.exists("note.md")).toBe(false);
    } finally {
      await a.cleanup();
      await b.cleanup();
    }
  });

  it("another device's version is still a conflict (only this device's own op is taken as its base)", async () => {
    const [a, b] = await pair();
    try {
      await a.write("note.md", "one\n");
      await a.sync();
      await b.sync();
      await b.write("note.md", "one, the laptop's wording\n");
      await b.sync();
      await a.rawWrite("note.md", utf8("one, the phone's wording\n"));
      await a.sync();
      await a.sync();
      expect((await conflictCopies(a)).length).toBe(1);
    } finally {
      await a.cleanup();
      await b.cleanup();
    }
  });
});

/** Let the first intent record for `path` reach the state file, then run `then` (the editor saving, the app dying). */
function afterIntentSaved(dev: Device, path: string, then: () => Promise<void>): () => boolean {
  const eng = dev.engine;
  const flush = eng.flushState.bind(eng);
  let fired = false;
  eng.flushState = async () => {
    await flush();
    if (!fired && eng.state.inflight[path]) {
      fired = true;
      await then();
    }
  };
  return () => fired;
}

const BASE = "title\nline two\nline three\n";
const LAPTOP = "title\nline two, edited on the laptop\nline three\n";
const TYPED = "title\nline two\nline three\ntyped on the phone\n";
const LATER = "title\nline two\nline three\ntyped on the phone\nand this a second later\n";
const MERGED = "title\nline two, edited on the laptop\nline three\ntyped on the phone\nand this a second later\n";

/** Both devices hold BASE; the laptop's edit is on the server; the phone has typed and not synced. */
async function diverged(): Promise<[Device, Device]> {
  const [a, b] = await pair();
  await a.write("note.md", BASE);
  await a.sync();
  await b.sync();
  await b.write("note.md", LAPTOP);
  await b.sync();
  await a.rawWrite("note.md", utf8(TYPED));
  return [a, b];
}

describe("the write-time check (VaultFS.write with the stat the decision was made from)", () => {
  it("NodeFS: writes when the file is as it was, refuses when it changed, appeared or vanished, and leaves nothing behind", async () => {
    const dir = mkdtempSync(join(tmpdir(), "obsync-seen-"));
    try {
      const fs = new NodeFS(dir, ".obsidian");
      await fs.write("a.md", utf8("one\n"), 1_700_000_000_000);
      const seen = (await fs.stat("a.md"))!;
      await fs.write("a.md", utf8("two\n"), 1_700_000_001_000, seen);
      expect(new TextDecoder().decode(await fs.read("a.md"))).toBe("two\n");
      // Changed since `seen` (the mtime moved, the size did not).
      await expect(fs.write("a.md", utf8("three\n"), 1_700_000_002_000, seen)).rejects.toBeInstanceOf(ConcurrentLocalEdit);
      expect(new TextDecoder().decode(await fs.read("a.md"))).toBe("two\n");
      // Decided on "no file", and one is there now.
      await expect(fs.write("a.md", utf8("three\n"), 1_700_000_002_000, null)).rejects.toBeInstanceOf(ConcurrentLocalEdit);
      // Decided on a file that is gone now.
      await expect(fs.write("gone.md", utf8("x\n"), 1_700_000_002_000, seen)).rejects.toBeInstanceOf(ConcurrentLocalEdit);
      expect(await fs.stat("gone.md")).toBeNull();
      // Decided on "no file", still none: written.
      await fs.write("new.md", utf8("x\n"), 1_700_000_002_000, null);
      expect(readdirSync(dir).sort()).toEqual(["a.md", "new.md"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("catches a save that lands after the engine's own last look (while the intent record is being saved)", async () => {
    const [a, b] = await diverged();
    try {
      const refused: string[] = [];
      const w = a.fs.write.bind(a.fs);
      a.fs.write = async (p, d, m, seen) => {
        try {
          return await w(p, d, m, seen);
        } catch (e) {
          if (e instanceof ConcurrentLocalEdit) refused.push(p);
          throw e;
        }
      };
      const fired = afterIntentSaved(a, "note.md", () => a.rawWrite("note.md", utf8(LATER)));
      await a.sync();
      await a.sync();
      expect(fired()).toBe(true);
      expect(refused).toEqual(["note.md"]); // only the filesystem's check stood between that save and the merge
      expect(await a.read("note.md")).toBe(MERGED);
      expect(await conflictCopies(a)).toEqual([]);
      expect(a.engine.state.inflight).toEqual({});
    } finally {
      await a.cleanup();
      await b.cleanup();
    }
  });
});

describe("the app killed around a merge's intent record", () => {
  /** Run one sync on the phone and "kill" it at `at`: the state file and the note are put back as they were then. */
  async function killedAt(a: Device, arm: (die: () => Promise<void>) => void): Promise<void> {
    const stateFile = await a.stateFile();
    let state = "";
    let note: Buffer | null = null;
    // Dead from that moment: nothing more is written here, nothing more reaches the server.
    const dead = () => {
      if (state) throw new NetworkError(srv.url, new Error("killed"));
    };
    const client = a.session.client;
    for (const k of ["postOps", "putBlob", "getBlob", "missingBlobs"] as const) {
      const orig = (client[k] as (...args: unknown[]) => unknown).bind(client);
      (client as unknown as Record<string, unknown>)[k] = async (...args: unknown[]) => (dead(), orig(...args));
    }
    const w = a.fs.write.bind(a.fs);
    a.fs.write = async (p, d, m, seen) => (dead(), w(p, d, m, seen));
    arm(async () => {
      if (state) return;
      state = readFileSync(stateFile, "utf8");
      note = readFileSync(join(a.dir, "note.md"));
    });
    await a.sync().catch(() => {});
    expect(state, "the kill point was never reached").not.toBe("");
    await a.engine.stop();
    writeFileSync(stateFile, state);
    writeFileSync(join(a.dir, "note.md"), note!);
    for (const f of await conflictCopies(a)) rmSync(join(a.dir, f));
    await a.restart({ crash: true });
  }

  it("between the record and the write: the edit is still a local edit, and is merged", async () => {
    const [a, b] = await diverged();
    try {
      await killedAt(a, (die) => afterIntentSaved(a, "note.md", die));
      expect(JSON.parse(readFileSync(await a.stateFile(), "utf8")).inflight["note.md"]).toBeTruthy();
      expect(await a.read("note.md")).toBe(TYPED);
      await a.sync();
      await a.sync();
      expect(await a.read("note.md")).toBe("title\nline two, edited on the laptop\nline three\ntyped on the phone\n");
      expect(await conflictCopies(a)).toEqual([]);
      await b.sync();
      expect(await b.read("note.md")).toBe(await a.read("note.md"));
    } finally {
      await a.cleanup();
      await b.cleanup();
    }
  });

  it("after a refused write: the record is gone from the state file at once, so the save that caused it is not taken for torn bytes", async () => {
    const [a, b] = await diverged();
    try {
      await killedAt(a, (die) => {
        afterIntentSaved(a, "note.md", () => a.rawWrite("note.md", utf8(LATER)));
        // The retry downloads the base again: the app dies there.
        const client = a.session.client;
        const get = client.getBlob.bind(client);
        let refused = false;
        const w = a.fs.write.bind(a.fs);
        a.fs.write = async (p, d, m, seen) => {
          try {
            return await w(p, d, m, seen);
          } catch (e) {
            if (e instanceof ConcurrentLocalEdit) refused = true;
            throw e;
          }
        };
        client.getBlob = async (v, id) => {
          if (refused) await die();
          return get(v, id);
        };
      });
      expect(JSON.parse(readFileSync(await a.stateFile(), "utf8")).inflight).toEqual({});
      expect(await a.read("note.md")).toBe(LATER);
      await a.sync();
      await a.sync();
      expect(await a.read("note.md")).toBe(MERGED);
      expect(await conflictCopies(a)).toEqual([]);
    } finally {
      await a.cleanup();
      await b.cleanup();
    }
  });

  it("bytes that are neither version are still overwritten, but a copy is kept in the trash first", async () => {
    const [a, b] = await diverged();
    try {
      await killedAt(a, (die) => afterIntentSaved(a, "note.md", die));
      // What a torn write, or a save in the same few milliseconds, leaves.
      await a.rawWrite("note.md", utf8("title\nline two, edi"));
      await a.sync();
      await a.sync();
      expect(await a.read("note.md")).toBe(LAPTOP);
      expect(await a.read(".trash/obsync-interrupted/note.md")).toBe("title\nline two, edi");
      expect(await conflictCopies(a)).toEqual([]);
    } finally {
      await a.cleanup();
      await b.cleanup();
    }
  });
});

describe("a push the server accepted whose answer was lost, with more going on", () => {
  const loseFirstAnswer = (a: Device) => {
    const client = a.session.client;
    const post = client.postOps.bind(client);
    let armed = true;
    client.postOps = async (v, ops) => {
      const res = await post(v, ops);
      if (armed) {
        armed = false;
        throw new NetworkError(srv.url, new Error("connection lost before the answer"));
      }
      return res;
    };
  };

  it("another device has already written on top of it: later typing merges with that, no conflict copy", async () => {
    const [a, b] = await pair();
    try {
      await a.write("note.md", "one\n");
      await a.sync();
      await b.sync();
      await a.rawWrite("note.md", utf8("one\ntwo\n"));
      loseFirstAnswer(a);
      await expect(a.sync()).rejects.toThrow(/offline/);
      // The laptop pulls the phone's accepted version and edits elsewhere in the note.
      await b.sync();
      expect(await b.read("note.md")).toBe("one\ntwo\n");
      await b.write("note.md", "zero\none\ntwo\n");
      await b.sync();
      await a.rawWrite("note.md", utf8("one\ntwo, and more on the same line\n"));
      await a.sync();
      await a.sync();
      expect(await conflictCopies(a)).toEqual([]);
      expect(await a.read("note.md")).toBe("zero\none\ntwo, and more on the same line\n");
      expect(a.engine.state.posted ?? {}).toEqual({});
      await b.sync();
      expect(await b.read("note.md")).toBe(await a.read("note.md"));
    } finally {
      await a.cleanup();
      await b.cleanup();
    }
  });

  it("an answer read but not settled (an earlier op of the same request failed to settle) is still an unread answer", async () => {
    const [a, b] = await pair();
    try {
      await a.write("a.md", "a\n");
      await a.write("b.md", "one\n");
      await a.sync();
      await b.sync();
      // The phone deletes a.md and edits b.md; the laptop's edit of a.md
      // reaches the server between the phone's pull and its push.
      await a.remove("a.md");
      await a.rawWrite("b.md", utf8("one\ntwo\n"));
      const client = a.session.client;
      const post = client.postOps.bind(client);
      const get = client.getBlob.bind(client);
      let once = false;
      let down = false;
      client.postOps = async (v, ops) => {
        if (!once) {
          once = true;
          await b.write("a.md", "a, edited on the laptop\n");
          await b.sync();
          down = true; // the answer arrives, then the network goes
        }
        return post(v, ops);
      };
      client.getBlob = async (v, id) => {
        if (down) throw new NetworkError(srv.url, new Error("network gone"));
        return get(v, id);
      };
      await expect(a.sync()).rejects.toThrow(/offline/);
      expect(once).toBe(true);
      down = false;
      await a.rawWrite("b.md", utf8("one\ntwo, and more on the same line\n"));
      await a.sync();
      await a.sync();
      expect(await conflictCopies(a)).toEqual([]);
      expect(await a.read("b.md")).toBe("one\ntwo, and more on the same line\n");
      expect(await a.read("a.md")).toBe("a, edited on the laptop\n");
    } finally {
      await a.cleanup();
      await b.cleanup();
    }
  });
});
