/**
 * End-to-end: real Go server, real files on disk, two or more Engines.
 * Covers the scenarios in DESIGN.md §6–8: bootstrap, propagation, rename
 * dedup, concurrent edits (merge and sibling), deletes, exclusions, config
 * dir mapping, state loss, interrupted writes, rotation, recovery, restore.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { promises as fsp } from "node:fs";
import { join } from "node:path";
import { TestServer, Device } from "./harness";
import { createVault, createInviteLink, joinWithLink, listDevices, removeDevice, setRecoveryPassphrase, joinWithPassphrase, reencrypt } from "../src/core/admin";
import { DEFAULT_EXCLUSIONS } from "../src/core/paths";
import { utf8 } from "../src/core/encoding";

let srv: TestServer;
beforeAll(async () => {
  srv = await TestServer.start();
});
afterAll(async () => {
  await srv.stop();
});

async function pair(): Promise<[Device, Device]> {
  const sa = await createVault(await srv.createLink(), "laptop");
  const link = await createInviteLink(sa);
  const sb = await joinWithLink(link, "phone");
  const a = await new Device("laptop", sa).start();
  const b = await new Device("phone", sb).start();
  return [a, b];
}

describe("two devices", () => {
  it("bootstraps, propagates, preserves bytes and mtimes, renames for free", async () => {
    const [a, b] = await pair();
    const png = new Uint8Array(70000).map((_, i) => (i * 7919) & 0xff);
    const mt = 1_700_000_000_000;
    await a.write("notes/hello.md", "# Hello\n\nworld\n", mt);
    await a.write("attachments/pic.png", png, mt + 1000);
    await a.write(".obsidian/app.json", '{"theme":"obsidian"}\n', mt + 2000);
    await a.write(".obsidian/plugins/dataview/data.json", '{"a":1}', mt + 3000);
    await a.write(".obsidian/workspace.json", '{"should":"not sync"}'); // excluded by default
    await a.sync();
    expect(a.uploads).toBe(4);
    await b.sync();
    expect(await b.files()).toEqual([".obsidian/app.json", ".obsidian/plugins/dataview/data.json", "attachments/pic.png", "notes/hello.md"]);
    expect(await b.read("notes/hello.md")).toBe("# Hello\n\nworld\n");
    expect(await b.readBytes("attachments/pic.png")).toEqual(png);
    expect((await b.fs.stat("notes/hello.md"))!.mtime).toBe(mt);
    expect(await b.exists(".obsidian/workspace.json")).toBe(false);

    // Edit on B flows back.
    await b.write("notes/hello.md", "# Hello\n\nworld, edited on phone\n");
    await b.sync();
    await a.sync();
    expect(await a.read("notes/hello.md")).toBe("# Hello\n\nworld, edited on phone\n");

    // Rename the big attachment on A: delete + put, zero blob uploads.
    const before = a.uploads;
    await a.write("attachments/renamed.png", png, mt + 1000);
    await a.remove("attachments/pic.png");
    await a.sync();
    expect(a.uploads).toBe(before);
    await b.sync();
    expect(await b.exists("attachments/pic.png")).toBe(false);
    expect(await b.readBytes("attachments/renamed.png")).toEqual(png);

    // Nothing to do → no network writes.
    const [u, p] = [a.uploads, a.posts];
    await a.sync();
    await b.sync();
    expect([a.uploads, a.posts]).toEqual([u, p]);
    await a.cleanup();
    await b.cleanup();
  });

  it("merges non-overlapping concurrent edits and makes siblings for overlapping ones", async () => {
    const [a, b] = await pair();
    await a.write("doc.md", "line1\nline2\nline3\nline4\n");
    await a.sync();
    await b.sync();
    // Non-overlapping: A edits top, B edits bottom.
    await a.write("doc.md", "LINE1\nline2\nline3\nline4\n");
    await b.write("doc.md", "line1\nline2\nline3\nLINE4\n");
    await a.sync();
    await b.sync(); // B: push conflicts → merge → push merged
    await a.sync(); // A receives the merge
    expect(await a.read("doc.md")).toBe("LINE1\nline2\nline3\nLINE4\n");
    expect(await b.read("doc.md")).toBe("LINE1\nline2\nline3\nLINE4\n");
    expect(a.conflicts.length + b.conflicts.length).toBe(0);

    // Overlapping: both change line2.
    await a.write("doc.md", "LINE1\nA2\nline3\nLINE4\n");
    await b.write("doc.md", "LINE1\nB2\nline3\nLINE4\n");
    await a.sync();
    await b.sync();
    await a.sync();
    expect(b.conflicts.length).toBe(1);
    const [, sibling] = b.conflicts[0];
    expect(sibling).toMatch(/^doc \(conflict phone \d{4}-\d{2}-\d{2} \d{4}\)\.md$/);
    expect(await b.read("doc.md")).toBe("LINE1\nA2\nline3\nLINE4\n"); // head wins at the path
    expect(await b.read(sibling)).toBe("LINE1\nB2\nline3\nLINE4\n"); // local kept beside it
    expect(await a.read(sibling)).toBe("LINE1\nB2\nline3\nLINE4\n"); // and synced to A
    expect(a.engine.conflictFiles()).toEqual([sibling]);

    // JSON config merge at key level.
    await a.write(".obsidian/app.json", '{\n  "a": 1,\n  "b": 2\n}\n');
    await a.sync();
    await b.sync();
    await a.write(".obsidian/app.json", '{\n  "a": 10,\n  "b": 2\n}\n');
    await b.write(".obsidian/app.json", '{\n  "a": 1,\n  "b": 20,\n  "c": 3\n}\n');
    await a.sync();
    await b.sync();
    await a.sync();
    expect(JSON.parse(await a.read(".obsidian/app.json"))).toEqual({ a: 10, b: 20, c: 3 });
    await a.cleanup();
    await b.cleanup();
  });

  it("deletes propagate; a local edit survives a stale remote delete", async () => {
    const [a, b] = await pair();
    await a.write("x.md", "x");
    await a.write("y.md", "y");
    await a.sync();
    await b.sync();
    await a.remove("x.md");
    await a.sync();
    await b.sync();
    expect(await b.exists("x.md")).toBe(false);
    // A deletes y while B edits y → B's edit wins and comes back to A.
    await a.remove("y.md");
    await b.write("y.md", "y edited");
    await a.sync();
    await b.sync();
    await a.sync();
    expect(await a.read("y.md")).toBe("y edited");
    expect(await b.read("y.md")).toBe("y edited");
    // B deletes while A edits: A's push conflicts with the tombstone → A keeps its edit.
    await b.remove("y.md");
    await b.sync();
    await a.write("y.md", "y edited again");
    await a.sync();
    await b.sync();
    expect(await b.read("y.md")).toBe("y edited again");
    await a.cleanup();
    await b.cleanup();
  });

  it("mass-deletion guard holds large deletions until confirmed", async () => {
    const sa = await createVault(await srv.createLink(), "laptop");
    let asked: string[] = [];
    const a = await new Device("laptop", sa, { massDelete: { min: 3, fraction: 0.2 }, hooks: { confirmMassDelete: async (p) => ((asked = p), false) } }).start();
    for (let i = 0; i < 10; i++) await a.write(`n${i}.md`, String(i));
    await a.sync();
    for (let i = 0; i < 5; i++) await a.remove(`n${i}.md`);
    const posts = a.posts;
    await a.sync();
    expect(asked.length).toBe(5);
    expect(a.posts).toBe(posts); // nothing pushed
    expect(a.engine.heldDeletes.length).toBe(5);
    a.engine.applyHeldDeletes();
    await a.engine.sync();
    expect(a.posts).toBe(posts + 5);
    await a.cleanup();
  });

  it("maps the config dir per device and honours per-device exclusions", async () => {
    const sa = await createVault(await srv.createLink(), "laptop");
    const sb = await joinWithLink(await createInviteLink(sa), "phone");
    const a = await new Device("laptop", sa).start();
    // B uses a differently named config dir and excludes a heavy plugin and a private folder.
    const b = await new Device("phone", sb, { configDir: ".obsidian-phone", exclusions: [...DEFAULT_EXCLUSIONS, "/$CONFIG/plugins/heavy/", "Private/"] }).start();
    await a.write(".obsidian/app.json", "{}");
    await a.write(".obsidian/plugins/heavy/main.js", "big");
    await a.write("Private/secret.md", "s");
    await a.write("notes/ok.md", "ok");
    await a.sync();
    await b.sync();
    expect(await b.files()).toEqual([".obsidian-phone/app.json", "notes/ok.md"]);
    // Un-excluding later fetches the head without a server change.
    await b.engine.setExclusions(DEFAULT_EXCLUSIONS);
    await b.engine.rebuildState();
    await b.sync();
    expect(await b.files()).toEqual([".obsidian-phone/app.json", ".obsidian-phone/plugins/heavy/main.js", "Private/secret.md", "notes/ok.md"]);
    await a.cleanup();
    await b.cleanup();
  });

  it("a joining device adopts the vault's config files instead of making conflict copies", async () => {
    const sa = await createVault(await srv.createLink(), "laptop");
    const a = await new Device("laptop", sa).start();
    await a.write(".obsidian/app.json", '{"theme":"dark","from":"A"}');
    await a.write(".obsidian/community-plugins.json", '["obsync","dataview"]');
    await a.write("notes/shared.md", "from A\n");
    await a.sync();
    const sb = await joinWithLink(await createInviteLink(sa), "phone");
    const b = await new Device("phone", sb).start();
    // Obsidian wrote defaults on B before the plugin joined, and the user also copied a note over by hand.
    await b.write(".obsidian/app.json", '{"legacyEditor":false,"safeMode":false}');
    await b.write(".obsidian/community-plugins.json", '["obsync"]');
    await b.write("notes/shared.md", "copied by hand, differs\n");
    await b.sync();
    expect(await b.read(".obsidian/app.json")).toBe('{"theme":"dark","from":"A"}');
    expect(await b.read(".obsidian/community-plugins.json")).toBe('["obsync","dataview"]');
    // A user file that differs with no shared base is preserved as a sibling, never discarded.
    expect(await b.read("notes/shared.md")).toBe("from A\n");
    expect(b.conflicts.length).toBe(1);
    expect(b.conflicts[0][1]).toMatch(/^notes\/shared \(conflict phone /);
    const files = await b.files();
    expect(files.filter((f) => f.includes("(conflict")).length).toBe(1); // only the note, no config siblings
    await a.sync();
    expect(await a.read(b.conflicts[0][1])).toBe("copied by hand, differs\n");
    await a.cleanup();
    await b.cleanup();
  });

  it("survives state loss and interrupted writes without spurious uploads", async () => {
    const [a, b] = await pair();
    for (let i = 0; i < 20; i++) await a.write(`n/${i}.md`, `note ${i}\n`);
    await a.sync();
    await b.sync();
    // Lose B's state (simulating a crash so the engine cannot write it back first).
    await b.engine.flushState();
    await fsp.rm(await b.stateFile());
    await b.restart({ crash: true });
    const [u, p] = [b.uploads, b.posts];
    await b.sync();
    expect([b.uploads, b.posts]).toEqual([u, p]);
    expect((await b.files()).length).toBe(20);
    // Interrupted write: inflight record says blob X is being written, disk has garbage.
    await a.write("n/0.md", "note 0 v2\n");
    await a.sync();
    await b.engine.flushState();
    const st = JSON.parse(await fsp.readFile(await b.stateFile(), "utf8"));
    st.inflight["n/0.md"] = { blob: "ff".repeat(32), seq: 99, size: 1, mtime: 1 };
    await fsp.writeFile(await b.stateFile(), JSON.stringify(st));
    await b.rawWrite("n/0.md", new TextEncoder().encode("partial garbage"));
    await b.restart({ crash: true });
    await b.sync();
    expect(await b.read("n/0.md")).toBe("note 0 v2\n");
    expect(b.uploads).toBe(u); // garbage was never uploaded
    await a.cleanup();
    await b.cleanup();
  });

  it("rotation locks out a removed device; new and recovered devices read everything", async () => {
    const [a, b] = await pair();
    await a.write("secret.md", "before rotation\n");
    await a.sync();
    await b.sync();
    await setRecoveryPassphrase(a.session, "correct horse battery staple");
    const roster = await listDevices(a.session);
    expect(roster.map((d) => d.name).sort()).toEqual(["(recovery passphrase)", "laptop", "phone"]);
    const phone = roster.find((d) => d.name === "phone")!;
    let progress = 0;
    await removeDevice(a.session, phone.id, () => progress++);
    expect(progress).toBeGreaterThan(0);
    const info = await a.session.client.vault(a.session.identity.vaultId);
    expect(info.epoch).toBe(2);
    expect(info.min_epoch).toBe(2); // everything re-encrypted
    expect(a.session.identity.keyring.epochs["1"]).toBeUndefined(); // old key pruned
    // Device names survive the rotation and the pruning of epoch 1 (they are
    // encrypted under the identity key, not the epoch key).
    expect((await listDevices(a.session)).filter((d) => !d.revoked_at).map((d) => d.name).sort()).toEqual(["(recovery passphrase)", "laptop"]);
    // B is locked out, and stays visibly so: scans and kicks must not flip
    // the status back to idle (the first-run walkthrough saw the bar lie).
    await expect(b.sync()).rejects.toThrow(/401|forbidden|removed/i);
    await b.engine.scan({ onlyDot: true });
    b.engine.kick(0);
    await new Promise((r) => setTimeout(r, 200));
    expect(b.engine.getStatus().phase).toBe("error");
    expect(b.engine.getStatus().message).toMatch(/removed from the vault/);
    // A keeps working under epoch 2.
    await a.write("after.md", "after rotation\n");
    await a.sync();
    // New device via invite reads old (re-encrypted) and new data.
    const sc = await joinWithLink(await createInviteLink(a.session), "tablet");
    const c = await new Device("tablet", sc).start();
    await c.sync();
    expect(await c.read("secret.md")).toBe("before rotation\n");
    expect(await c.read("after.md")).toBe("after rotation\n");
    // Recovery join with only the passphrase.
    const sd = await joinWithPassphrase(srv.url, a.session.identity.vaultId, "correct horse battery staple", "desktop2");
    const d = await new Device("desktop2", sd).start();
    await d.sync();
    expect(await d.read("secret.md")).toBe("before rotation\n");
    await expect(joinWithPassphrase(srv.url, a.session.identity.vaultId, "wrong", "x")).rejects.toThrow(/passphrase/);
    // A second rotation reaches C and D through the keybox without a restart.
    await removeDevice(a.session, (await listDevices(a.session)).find((x) => x.name === "tablet")!.id);
    await a.write("epoch3.md", "e3\n");
    await a.sync();
    await d.sync();
    expect(await d.read("epoch3.md")).toBe("e3\n");
    await expect(c.sync()).rejects.toThrow();
    await Promise.all([a.cleanup(), b.cleanup(), c.cleanup(), d.cleanup()]);
  }, 120_000);

  it("a compromised member cannot make another device write outside the vault or under a different path", async () => {
    const [a, b] = await pair();
    await a.write("notes/a.md", "legit\n");
    await a.sync();
    await b.sync();
    expect(await b.read("notes/a.md")).toBe("legit\n");
    // Attacker (holding A's keys and token) crafts ops by hand: valid
    // ciphertext, but the metadata path is not the path the op is keyed by,
    // or escapes the vault, or targets the config dir under a note's id.
    const { vc, client, identity } = a.session;
    const pid = await vc.pathId("notes/a.md");
    const payload = utf8("pwned\n");
    const bid = await vc.blobId(payload);
    await client.putBlob(identity.vaultId, bid, await vc.encryptBlob(bid, payload));
    const head = (await client.history(identity.vaultId, pid)).at(-1)!.seq;
    const evil = async (path: string, base: number) => ({
      op_id: Math.random().toString(16).slice(2).padEnd(24, "0"),
      path_id: pid,
      blob_id: bid,
      meta_enc: await vc.encryptMeta(pid, { path, mtime: Date.now(), size: payload.length }),
      meta_epoch: vc.keyring.current,
      base_seq: base,
    });
    let base = head;
    for (const path of ["../escaped.txt", "notes/../$CONFIG/plugins/obsync/pwned.js", "$CONFIG/plugins/obsync/pwned.js", "notes/other.md", "notes/a.md" /* the one honest op */]) {
      const r = await client.postOps(identity.vaultId, [await evil(path, base)]);
      expect(r.results[0].seq ?? 0).toBeGreaterThan(0);
      base = r.results[0].seq!;
    }
    const refused: string[] = [];
    b.engine["hooks"].onSkipped = (p: string) => refused.push(p);
    const logsBefore = b.logs.length;
    await b.sync();
    const files = await b.files();
    expect(files.filter((f) => /pwned|other\.md/.test(f))).toEqual([]);
    // The refusals are reported like any other skipped ops: the user learns
    // files exist in the vault that this device will never show. A batch
    // with several is one notice naming the count (round 13: a member's
    // thousand bad rows must not become a thousand notices), and the log
    // names every one.
    expect(refused).toEqual([expect.stringMatching(/^4 changes \(\.\.\/escaped\.txt, notes\/\.\.\/\$CONFIG\/plugins\/obsync\/pwned\.js, \$CONFIG\/plugins\/obsync\/pwned\.js, …\)$/)]);
    expect(b.logs.slice(logsBefore).filter((l) => /unsafe or mismatched path; refusing to apply it/.test(l)).length).toBe(4);
    expect(await fsp.readFile(join(b.dir, "..", "escaped.txt"), "utf8").catch(() => null)).toBeNull();
    // The honest op at the end was applied; nothing else was.
    expect(await b.read("notes/a.md")).toBe("pwned\n");
    expect(b.conflicts.length).toBe(0);
    await a.cleanup();
    await b.cleanup();
  });

  it("one undecryptable blob or unusable name is skipped and reported; sync continues", async () => {
    const [a, b] = await pair();
    await a.write("good.md", "good\n");
    await a.sync();
    await b.sync();
    // A key holder overwrote a blob's bytes with garbage (the only party who
    // can upload at all). B must not stall on it.
    const { vc, client, identity } = a.session;
    const victim = utf8("victim\n");
    const vid = await vc.blobId(victim);
    await client.putBlob(identity.vaultId, vid, await vc.encryptBlob(vid, victim));
    const garbage = await vc.encryptBlob(vid, utf8("not the victim bytes"));
    await client.putBlob(identity.vaultId, vid, garbage, { replace: true });
    const pid = await vc.pathId("victim.md");
    const r = await client.postOps(identity.vaultId, [{ op_id: "f".repeat(24), path_id: pid, blob_id: vid, meta_enc: await vc.encryptMeta(pid, { path: "victim.md", mtime: Date.now(), size: 7 }), meta_epoch: vc.keyring.current, base_seq: 0 }]);
    expect(r.results[0].seq).toBeGreaterThan(0);
    // A later, healthy op must still arrive.
    await a.write("after.md", "after\n");
    await a.sync();
    const skipped: string[] = [];
    b.engine["hooks"].onSkipped = (p: string) => skipped.push(p);
    await b.sync();
    expect(await b.read("after.md")).toBe("after\n");
    expect(skipped).toEqual(["victim.md"]);
    expect((await b.files()).includes("victim.md")).toBe(false);
    // B edits the bad path locally before the repair: its push conflicts
    // with a head it cannot read. That must not turn B's every sync red,
    // and B's other changes must still go out.
    await b.write("victim.md", "B's own words\n");
    await b.write("other.md", "other\n");
    await b.sync();
    expect(b.engine.getStatus().phase).toBe("idle");
    await a.sync();
    expect(await a.read("other.md")).toBe("other\n");
    // Re-saving on the author would upload nothing (the id is "present"), so
    // the repair is an explicit re-upload: replace the bytes, post a new op.
    await a.write("victim.md", "victim\n");
    await a.engine.reupload("victim.md");
    await b.write("victim.md", "B's own words\n"); // still dirty on B
    await b.sync();
    await b.sync();
    expect(await b.read("victim.md").catch(() => "missing")).toBe("victim\n");
    // B's words survive as a conflict sibling.
    expect((await b.files()).some((f) => /^victim \(conflict /.test(f))).toBe(true);
    await a.cleanup();
    await b.cleanup();
  });

  it("a file held open by another program: the remote edit is reported once, retried, and lands when the file is free", async () => {
    const [a, b] = await pair();
    await a.write("open.md", "v1\n");
    await a.sync();
    await b.sync();
    // B's editor (or an antivirus scanner) holds open.md with an exclusive lock:
    // Windows refuses the write with EBUSY. Simulate at the file layer.
    const realWrite = b.fs.write.bind(b.fs);
    let locked = true;
    b.fs.write = async (p, data, mtime, seen) => {
      if (locked && p === "open.md") throw new Error("EBUSY: resource busy or locked, open 'open.md'");
      return realWrite(p, data, mtime, seen);
    };
    const skipped: [string, string][] = [];
    b.engine["hooks"].onSkipped = (p: string, why: string) => skipped.push([p, why]);
    await a.write("open.md", "v2\n");
    await a.sync();
    await b.sync();
    expect(skipped).toEqual([["open.md", "the file is in use by another program; it will be retried"]]);
    expect(await b.read("open.md")).toBe("v1\n");
    expect(b.engine.getStatus().phase).toBe("idle");
    // Still locked: retried silently, nothing partial, no second notice.
    await b.sync();
    expect(skipped.length).toBe(1);
    expect(await b.read("open.md")).toBe("v1\n");
    expect((await b.files()).filter((f) => f.startsWith("open"))).toEqual(["open.md"]);
    // Released: the next cycle applies it with no one touching the file.
    locked = false;
    await b.sync();
    expect(await b.read("open.md")).toBe("v2\n");
    expect(b.uploads).toBe(0);
    await a.cleanup();
    await b.cleanup();
  });

  it("a real folder literally named $CONFIG is left alone", async () => {
    const [a, b] = await pair();
    await a.write("$CONFIG/app.json", "{\"not\":\"config\"}");
    await a.write("ok.md", "ok\n");
    await a.sync();
    await b.sync();
    expect(await b.read("ok.md")).toBe("ok\n");
    expect((await b.files()).some((f) => f.startsWith("$CONFIG"))).toBe(false);
    expect(await fsp.readFile(join(b.dir, ".obsidian/app.json"), "utf8").catch(() => null)).toBeNull();
    await a.cleanup();
    await b.cleanup();
  });

  it("restores the vault to a point in time", async () => {
    const [a, b] = await pair();
    await a.write("r.md", "v1\n");
    await a.sync();
    await new Promise((r) => setTimeout(r, 20));
    const t = Date.now();
    await new Promise((r) => setTimeout(r, 20));
    await a.write("r.md", "v2\n");
    await a.write("new.md", "n\n");
    await a.sync();
    await b.sync();
    const res = await a.session.client.restore(a.session.identity.vaultId, t);
    expect(res.emitted).toBe(1); // r.md back to v1; new.md did not exist at t and is untouched
    await a.sync();
    await b.sync();
    expect(await a.read("r.md")).toBe("v1\n");
    expect(await b.read("r.md")).toBe("v1\n");
    expect(await b.exists("new.md")).toBe(true);
    await a.cleanup();
    await b.cleanup();
  });
});
