/**
 * Two devices change a plugin's settings before they meet, and one setting
 * clashes. The whole local file used to be put aside for it, so every other
 * setting changed on that device went out of use as well.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { TestServer, Device } from "./harness";
import { createVault, createInviteLink, joinWithLink } from "../src/core/admin";
import { CONFLICT_RE } from "../src/core/paths";

let srv: TestServer;
beforeAll(async () => {
  srv = await TestServer.start();
});
afterAll(async () => {
  await srv.stop();
});

const P = ".obsidian/plugins/ic-explorer/data.json";
const json = (v: unknown) => JSON.stringify(v, null, 2);

describe("settings changed on two devices", () => {
  it("one clash keeps the other changes of both, and a copy of the local file", async () => {
    const sa = await createVault(await srv.createLink(), "mac");
    const sb = await joinWithLink(await createInviteLink(sa), "phone");
    const mac = await new Device("mac", sa).start();
    const phone = await new Device("phone", sb).start();
    try {
      await mac.write(P, json({ items: { "TODO.md": { color: "red" } }, days: 7 }));
      await mac.sync();
      await phone.sync();
      const many = Object.fromEntries(Array.from({ length: 19 }, (_, i) => [`n${i}.md`, { color: "blue" }]));
      const onPhone = json({ items: { "TODO.md": { color: "blue" }, ...many }, days: 7 });
      await phone.write(P, onPhone);
      await mac.write(P, json({ items: { "TODO.md": { color: "green" } }, days: 3 }));
      await mac.sync();
      await phone.sync();
      await mac.sync();
      await phone.sync();
      const want = { items: { "TODO.md": { color: "green" }, ...many }, days: 3 };
      for (const d of [mac, phone]) {
        expect(JSON.parse((await d.read(P))!)).toEqual(want);
        const copies = (await d.files()).filter((f) => CONFLICT_RE.test(f));
        expect(copies).toHaveLength(1);
        expect(await d.read(copies[0])).toBe(onPhone);
      }
      expect(phone.conflicts).toHaveLength(1);
      expect(mac.conflicts).toHaveLength(0);
    } finally {
      await Promise.all([mac.cleanup(), phone.cleanup()]);
    }
  });
});
