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
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { TestServer, Device } from "./harness";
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
