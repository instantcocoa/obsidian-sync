/** Named checkpoints, against the real server: nothing missed when made, complete when restored. */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { TestServer, Device } from "./harness";
import { createCheckpoint, createInviteLink, createVault, joinWithLink, listCheckpoints, listDevices, removeDevice } from "../src/core/admin";
import { HttpError } from "../src/core/transport";
import { fromB64 } from "../src/core/encoding";

let srv: TestServer;
beforeAll(async () => {
  srv = await TestServer.start();
});
afterAll(async () => {
  await srv.stop();
});

async function pair(): Promise<[Device, Device]> {
  const sa = await createVault(await srv.createLink(), "laptop");
  const sb = await joinWithLink(await createInviteLink(sa), "phone");
  return [await new Device("laptop", sa).start(), await new Device("phone", sb).start()];
}

describe("checkpoints", () => {
  it("survive cleanup and a key rotation, and restore everything on every device", async () => {
    const [a, b] = await pair();
    await a.write("note.md", "good\n");
    await a.write("gone.md", "still wanted\n");
    await a.write(".obsidian/plugins/x/data.json", '{"v":1}');
    await a.engine.uploadAll(); // no sync before it: this is what must catch the edits
    const cp = await createCheckpoint(a.session, "  before the cleanup ");
    await b.sync();

    await a.write("note.md", "better?\n");
    await a.sync();
    await a.write("note.md", "ruined\n");
    await a.write("new.md", "made later\n");
    await a.write(".obsidian/plugins/x/data.json", '{"v":2}');
    await a.remove("gone.md");
    await a.sync();
    await srv.gc("0s");

    const phone = (await listDevices(a.session)).find((d) => d.name === "phone")!;
    await removeDevice(a.session, phone.id);
    await a.sync();
    const c = await new Device("tablet", await joinWithLink(await createInviteLink(a.session), "tablet")).start();
    await c.sync();

    // The tablet joined after the rotation and can still read the name.
    const list = await listCheckpoints(c.session);
    expect(list.map((x) => [x.id, x.name])).toEqual([[cp.id, "before the cleanup"]]);
    const res = await c.session.client.restore(c.session.identity.vaultId, { checkpoint: cp.id });
    expect(res).toMatchObject({ emitted: 3, skipped_path_ids: [] });
    for (const d of [a, c]) {
      await d.sync();
      expect(await d.read("note.md")).toBe("good\n");
      expect(await d.read("gone.md")).toBe("still wanted\n");
      expect(await d.read("new.md")).toBe("made later\n");
      expect(await d.read(".obsidian/plugins/x/data.json")).toBe('{"v":1}');
    }
    await c.session.client.deleteCheckpoint(c.session.identity.vaultId, cp.id);
    expect(await listCheckpoints(a.session)).toEqual([]);
    for (const d of [a, b, c]) await d.cleanup();
  });

  it("uploadAll refuses when something cannot be uploaded", async () => {
    const [a, b] = await pair();
    await a.write("x.md", "x\n");
    await srv.halt();
    await expect(a.engine.uploadAll()).rejects.toThrow(/Could not reach/);
    await srv.resume();
    await a.engine.uploadAll();
    a.engine.heldDeletes = ["y.md"];
    await expect(a.engine.uploadAll()).rejects.toThrow(/waiting for your confirmation/);
    for (const d of [a, b]) await d.cleanup();
  });

  it("a name moved to another checkpoint is not believed, nor a device name", async () => {
    const [a, b] = await pair();
    const { vc, client, identity } = a.session;
    const one = await createCheckpoint(a.session, "one");
    const wire = (await client.checkpoints(identity.vaultId))[0];
    expect(Buffer.from(fromB64(wire.name_enc)).toString("latin1")).not.toContain("one");
    expect(await vc.decryptCheckpointName(fromB64(wire.name_enc), one.id)).toBe("one");
    expect(await vc.decryptCheckpointName(fromB64(wire.name_enc), "f".repeat(64))).toBeNull();
    expect(await vc.decryptCheckpointName(await vc.encryptName("one", one.id), one.id)).toBeNull();
    for (const d of [a, b]) await d.cleanup();
  });

  it("says plainly that the server is too old", async () => {
    const [a, b] = await pair();
    a.session.client.checkpoints = async () => {
      throw new HttpError(404, "404 page not found", "/checkpoints");
    };
    await expect(listCheckpoints(a.session)).rejects.toThrow(/too old for checkpoints/);
    for (const d of [a, b]) await d.cleanup();
  });
});
