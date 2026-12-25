/**
 * Onboarding through the real settings UI (no plugin methods), with the
 * server's rate limiter ON, plus direct observation of the Obsidian
 * integration points the engine relies on: reconcileInternalFile, snippet
 * reload, and what Obsidian itself writes under .obsidian on each instance.
 *
 * Runs only when OBSIDIAN_BIN is set (see obsidian.test.ts).
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { promises as fsp } from "node:fs";
import { join } from "node:path";
import { TestServer } from "./harness";
import { ObsidianInstance, OBSIDIAN_BIN } from "./obsidian-harness";

describe.skipIf(!OBSIDIAN_BIN)("real Obsidian, settings UI onboarding, rate limiter on", () => {
  let srv: TestServer;
  let a: ObsidianInstance;
  let b: ObsidianInstance;

  beforeAll(async () => {
    srv = await TestServer.start({ rateLimit: true });
    [a, b] = await Promise.all([ObsidianInstance.launch("ui-a"), ObsidianInstance.launch("ui-b")]);
  }, 180_000);

  afterAll(async () => {
    await Promise.all([a?.stop(), b?.stop()]);
    await srv?.stop();
  });

  it("first device: Settings → paste the create link printed by `obsync vault create` → Connect", async () => {
    await a.openSettings();
    // A malformed link is reported, not silently ignored.
    await a.fill("obsync://join#… or obsync://create#…", "obsync://create#nonsense");
    await a.clickButton("Connect");
    expect(await a.waitForNotice(/create link/, 5_000)).not.toBeNull();
    await a.fill("obsync://join#… or obsync://create#…", await srv.createLink());
    await a.clickButton("Connect");
    expect(await a.waitForNotice(/vault created/)).not.toBeNull();
    expect(await a.waitFor(() => Boolean((globalThis as any).app.plugins.plugins.obsync.settings.identity), 20_000)).toBe(true);
    expect(await a.waitFor(() => Boolean((globalThis as any).app.plugins.plugins.obsync.engine), 20_000)).toBe(true);
    // The tab re-rendered into the "joined" view.
    expect(await (await a.locator('button:has-text("Generate")')).count()).toBeGreaterThan(0);
    await a.closeSettings();
  }, 60_000);

  it("second device: Settings → paste invite link → Connect", async () => {
    // Generate via the UI on A: the modal shows the link in a textarea.
    await a.openSettings();
    await a.clickButton("Generate");
    const link = await (await a.locator("textarea[readonly]")).inputValue({ timeout: 10_000 });
    expect(link.startsWith("obsync://join#")).toBe(true);
    await a.page.keyboard.press("Escape");
    await a.closeSettings();

    await b.openSettings();
    await b.fill("obsync://join#… or obsync://create#…", link);
    await b.clickButton("Connect");
    const joined = await b.waitFor(() => Boolean((globalThis as any).app.plugins.plugins.obsync.settings.identity), 20_000);
    if (!joined) {
      const notices = await b.eval(() => Array.from(document.querySelectorAll(".notice")).map((n) => n.textContent));
      const field = await (await b.locator('input[placeholder="obsync://join#… or obsync://create#…"]')).inputValue().catch(() => "?");
      throw new Error(`UI join failed. notices=${JSON.stringify(notices)} field=${field.slice(0, 40)}…\n${await b.diagnostics()}`);
    }
    await b.closeSettings();
    await a.eval((_p, app) => app.vault.create("UI.md", "joined through the UI\n"));
    expect(await b.waitForFile("UI.md", "joined through the UI\n")).not.toBeNull();
  }, 90_000);

  it("reconcileInternalFile is called and Obsidian sees synced snippets", async () => {
    // Observe the undocumented call on B by wrapping it in place.
    await b.eval((_p, app) => {
      const ad = app.vault.adapter;
      (globalThis as any).__reconcileCalls = [];
      (globalThis as any).__reconcileExists = typeof ad.reconcileInternalFile === "function";
      if (typeof ad.reconcileInternalFile === "function") {
        const orig = ad.reconcileInternalFile.bind(ad);
        ad.reconcileInternalFile = (p: string) => {
          (globalThis as any).__reconcileCalls.push(p);
          return orig(p);
        };
      }
    });
    await fsp.mkdir(join(a.vault, ".obsidian/snippets"), { recursive: true });
    await fsp.writeFile(join(a.vault, ".obsidian/snippets/ui-test.css"), "body { --ui-test: 1; }\n");
    expect(await b.waitForFile(".obsidian/snippets/ui-test.css", "body { --ui-test: 1; }\n", 60_000)).not.toBeNull();
    const exists = await b.eval(() => (globalThis as any).__reconcileExists);
    const calls: string[] = await b.eval(() => (globalThis as any).__reconcileCalls);
    expect(exists).toBe(true);
    expect(calls).toContain(".obsidian/snippets/ui-test.css");
    // The hook asked customCss to reload; Obsidian lists the snippet.
    expect(await b.waitFor(() => ((globalThis as any).app.customCss?.snippets ?? []).includes("ui-test"), 15_000)).toBe(true);
  }, 90_000);

  it("what Obsidian itself writes under .obsidian, and whether engine restarts cause config conflicts", async () => {
    // Restart B's engine several times while both instances idle; Obsidian
    // may rewrite app.json/appearance.json on its own. Record what happens.
    for (let i = 0; i < 4; i++) {
      await b.eval(async (plugin) => {
        await plugin.engine.stop();
        plugin.engine = null;
        await plugin.startEngine();
      });
      await new Promise((r) => setTimeout(r, 2500));
    }
    await new Promise((r) => setTimeout(r, 4000));
    const report: string[] = [];
    for (const [name, inst] of [["A", a], ["B", b]] as const) {
      for (const f of (await fsp.readdir(join(inst.vault, ".obsidian"))).filter((x) => x.endsWith(".json")).sort()) {
        report.push(`${name} .obsidian/${f}: ${await fsp.readFile(join(inst.vault, ".obsidian", f), "utf8")}`);
      }
    }
    console.log(report.join("\n"));
    const conflictsB: string[] = await b.eval((plugin) => plugin.engine.conflictFiles());
    const conflictsA: string[] = await a.eval((plugin) => plugin.engine.conflictFiles());
    expect(conflictsA).toEqual([]);
    expect(conflictsB).toEqual([]);
    // Both instances agree on every config file.
    for (const f of ["app.json", "appearance.json", "community-plugins.json"]) {
      const fa = await fsp.readFile(join(a.vault, ".obsidian", f), "utf8").catch(() => null);
      const fb = await fsp.readFile(join(b.vault, ".obsidian", f), "utf8").catch(() => null);
      expect(fb).toBe(fa);
    }
  }, 120_000);

  it("checkpoint through the UI: takes in text typed a moment ago, and Restore brings it back on both devices", async () => {
    await a.eval(async (_p, app) => {
      const f = await app.vault.create("Checkpoint.md", "saved");
      const leaf = app.workspace.getLeaf("tab");
      await leaf.openFile(f);
      await leaf.setViewState({ type: "markdown", state: { file: f.path, mode: "source" } });
      // Typed and not on disk yet: Obsidian saves a moment later.
      leaf.view.editor.setValue("saved and just typed");
      app.commands.executeCommandById("obsync:checkpoint");
    });
    await a.fill("Before the big cleanup", "ui checkpoint");
    await a.clickModalButton("Create");
    expect(await a.waitForNotice(/checkpoint "ui checkpoint" created/)).not.toBeNull();
    expect(await b.waitForFile("Checkpoint.md", "saved and just typed")).not.toBeNull();

    await a.eval((_p, app) => app.vault.modify(app.vault.getFileByPath("Checkpoint.md"), "ruined"));
    expect(await b.waitForFile("Checkpoint.md", "ruined")).not.toBeNull();

    await a.eval((_p, app) => void app.commands.executeCommandById("obsync:checkpoints"));
    await a.clickModalButton("Restore"); // in the list
    await a.waitFor(() => document.querySelectorAll(".modal").length > 1, 5_000);
    await a.clickModalButton("Restore"); // the confirmation on top of it
    expect(await a.waitForNotice(/restored \d+ files/)).not.toBeNull();
    expect(await a.waitForFile("Checkpoint.md", "saved and just typed")).not.toBeNull();
    expect(await b.waitForFile("Checkpoint.md", "saved and just typed")).not.toBeNull();
    expect(await a.waitFor(() => document.querySelectorAll(".modal").length === 0, 5_000)).toBe(true);
  }, 120_000);

  it("PIN protection: keys sealed on disk, plugin reload locks, wrong PIN refused, right PIN unlocks", async () => {
    // The OS keychain is real on macOS (Keychain) and Windows (DPAPI) and the
    // plugin must offer it there; on a headless Linux box Electron falls back
    // to basic_text and the plugin must say it is unavailable, not pretend.
    const opts: { method: string; available: boolean }[] = await a.eval((plugin) => plugin.protectionOptions());
    const safe = opts.find((o) => o.method === "safe")!;
    if (process.platform === "linux") {
      expect(safe.available).toBe(false);
      await expect(a.eval((plugin) => plugin.setProtection("safe"))).rejects.toThrow(/keychain/);
    } else {
      expect(safe.available).toBe(true);
      await a.eval((plugin) => plugin.setProtection("safe"));
      const sealed = JSON.parse(await a.readJsonFile(".obsidian/plugins/obsync/data.json"));
      expect(sealed.identity).toBeNull();
      expect(sealed.sealed.method).toBe("safe");
      await a.eval((plugin) => plugin.setProtection("none"));
    }

    await a.eval((plugin) => plugin.setProtection("pin", { pin: "4321-abcd" }));
    const onDisk = JSON.parse(await a.readJsonFile(".obsidian/plugins/obsync/data.json"));
    expect(onDisk.identity).toBeNull();
    expect(onDisk.sealed.method).toBe("pin");
    const raw = await a.readJsonFile(".obsidian/plugins/obsync/data.json");
    expect(raw).not.toContain("dv_"); // device token not in the clear
    expect(raw).not.toMatch(/"k_id"/);

    // Reload the plugin as Obsidian would at startup: it must come up locked and prompt.
    await a.eval(async (_p, app) => {
      await app.plugins.disablePlugin("obsync");
      await app.plugins.enablePlugin("obsync");
    });
    expect(await a.waitFor(() => (globalThis as any).app.plugins.plugins.obsync?.locked === true, 15_000)).toBe(true);
    expect(await a.eval((plugin) => plugin.engine)).toBeNull();
    expect(await a.waitFor(() => document.querySelectorAll('.modal input[type="password"]').length > 0, 15_000)).toBe(true);
    // Wrong PIN: still locked, a notice explains.
    await (await a.locator('.modal input[type="password"]')).fill("wrong-pin");
    await a.clickModalButton("Unlock");
    // Other notices may be up (a device joined, keys sealed): look at all of them.
    expect(await a.waitFor(() => Array.from(document.querySelectorAll(".notice")).some((n) => /wrong PIN/.test(n.textContent ?? "")), 10_000)).toBe(true);
    expect(await a.eval((plugin) => plugin.locked)).toBe(true);
    // Right PIN via the "Unlock vault keys" command path.
    await a.eval((plugin) => void plugin.unlock());
    expect(await a.waitFor(() => document.querySelectorAll('.modal input[type="password"]').length > 0, 10_000)).toBe(true);
    await (await a.locator('.modal input[type="password"]')).fill("4321-abcd");
    await a.clickModalButton("Unlock");
    expect(await a.waitFor(() => Boolean((globalThis as any).app.plugins.plugins.obsync.engine) && !(globalThis as any).app.plugins.plugins.obsync.locked, 20_000)).toBe(true);
    // And it syncs again.
    await a.eval((_p, app) => app.vault.create("After unlock.md", "unlocked\n"));
    expect(await b.waitForFile("After unlock.md", "unlocked\n")).not.toBeNull();
    // Back to none for the remaining tests.
    await a.eval((plugin) => plugin.setProtection("none"));
    const clear = JSON.parse(await a.readJsonFile(".obsidian/plugins/obsync/data.json"));
    expect(clear.identity).not.toBeNull();
    expect(clear.sealed).toBeNull();
  }, 150_000);

  it("device keychain protection against Obsidian's real secret storage: sealed, confirmed on reload, removed on switch", async () => {
    // app.secretStorage exists from Obsidian 1.11.4; older pins skip.
    const has = await a.eval((_p, app) => typeof (app as any).secretStorage?.setSecret === "function");
    if (!has) return;
    await a.eval(() => void ((globalThis as any).__obsyncSecretOnDesktop = true));
    expect((await a.eval((plugin) => plugin.protectionOptions())).find((o: { method: string }) => o.method === "secret").available).toBe(true);
    await a.eval((plugin) => plugin.setProtection("secret"));
    let onDisk = JSON.parse(await a.readJsonFile(".obsidian/plugins/obsync/data.json"));
    expect(onDisk.sealed.method).toBe("secret");
    expect(onDisk.identity).toBeNull();
    // Where the renderer can read Obsidian's native secret store back (Linux
    // desktop has a Capacitor bridge; macOS and Windows do not), the write is
    // confirmed at once and nothing is kept. Where it cannot, the previous
    // form stays on disk until a later launch has read the key.
    const confirmedAtOnce = !onDisk.protection.fallback;
    if (confirmedAtOnce) expect(onDisk.protection.pending).toBeUndefined();
    else expect(onDisk.protection.pending).toBeTruthy();
    const id: string = onDisk.protection.secretId;
    expect(id).toMatch(/^obsync-[0-9a-f]+-[0-9a-f]+$/);
    // The key is in Obsidian's own store, 32 bytes of hex, under our id.
    expect(await a.eval((_p, app, i) => (app as any).secretStorage.listSecrets().includes(i), id)).toBe(true);
    expect(await a.eval((_p, app, i) => /^[0-9a-f]{64}$/.test((app as any).secretStorage.getSecret(i)), id)).toBe(true);

    const reload = async () => {
      await a.eval(async (_p, app) => {
        await app.plugins.disablePlugin("obsync");
        await app.plugins.enablePlugin("obsync");
      });
      expect(await a.waitFor(() => Boolean((globalThis as any).app.plugins.plugins.obsync?.engine) && !(globalThis as any).app.plugins.plugins.obsync.locked, 30_000)).toBe(true);
      expect(await a.eval(() => document.querySelectorAll('.modal input[type="password"]').length)).toBe(0);
    };
    if (confirmedAtOnce) {
      await reload();
    } else {
      // A plugin reload in the context that wrote the entry opens by itself
      // but confirms nothing: Obsidian may still hold the secret only in
      // memory, so the fallback copy stays (unlockFromSecret).
      await reload();
      expect(JSON.parse(await a.readJsonFile(".obsidian/plugins/obsync/data.json")).protection.fallback).toBeTruthy();
      // An app relaunch is a new JavaScript context. The per-context nonce
      // lives on globalThis, so dropping it is what a relaunch looks like to
      // the plugin: the key was found in a context that did not write it, the
      // entry is confirmed, and the fallback copy is dropped.
      await a.eval(() => void delete (globalThis as any).__obsyncSecretContext);
      await reload();
    }
    const raw = await a.readJsonFile(".obsidian/plugins/obsync/data.json");
    onDisk = JSON.parse(raw);
    expect(onDisk.protection.fallback).toBeUndefined();
    expect(onDisk.identity).toBeNull();
    expect(raw).not.toContain("dv_"); // nothing of the keys in the clear
    // And it syncs.
    await a.eval((_p, app) => app.vault.create("After keychain.md", "sealed by the keychain\n"));
    expect(await b.waitForFile("After keychain.md", "sealed by the keychain\n")).not.toBeNull();

    // The entry deleted behind the plugin's back (a reinstall): locked, sealed keys untouched.
    const savedKey: Promise<string> = a.eval((_p, app, i) => (app as any).secretStorage.getSecret(i), id);
    await savedKey;
    const before = await a.readJsonFile(".obsidian/plugins/obsync/data.json");
    await a.eval((_p, app, i) => (app as any).secretStorage.deleteSecret(i), id);
    await a.eval(async (_p, app) => {
      await app.plugins.disablePlugin("obsync");
      await app.plugins.enablePlugin("obsync");
    });
    expect(await a.waitFor(() => (globalThis as any).app.plugins.plugins.obsync?.locked === true, 15_000)).toBe(true);
    expect(await a.readJsonFile(".obsidian/plugins/obsync/data.json")).toBe(before);
    // Put the entry back (what a keychain restore would do) and it opens again.
    const key = JSON.parse(before).protection.secretId;
    expect(key).toBe(id);
    await a.eval((_p, app, i, v) => (app as any).secretStorage.setSecret(i, v), id, await savedKey);
    await a.eval((plugin) => void plugin.unlock());
    expect(await a.waitFor(() => Boolean((globalThis as any).app.plugins.plugins.obsync.engine) && !(globalThis as any).app.plugins.plugins.obsync.locked, 30_000)).toBe(true);

    // Back to none: the keychain entry is removed with it.
    await a.eval((plugin) => plugin.setProtection("none"));
    expect(await a.eval((_p, app, i) => (app as any).secretStorage.listSecrets().includes(i), id)).toBe(false);
    const clear = JSON.parse(await a.readJsonFile(".obsidian/plugins/obsync/data.json"));
    expect(clear.identity).not.toBeNull();
    expect(clear.sealed).toBeNull();
    await a.eval(() => void ((globalThis as any).__obsyncSecretOnDesktop = false));
  }, 180_000);

  it("recovery passphrase brute force is throttled; the UI reports it", async () => {
    await a.eval((plugin) => plugin.setRecovery("correct horse battery staple"));
    const vaultId = (await a.eval((p) => p.settings.identity)).vaultId;
    await b.eval((plugin) => plugin.leaveVault());
    const codes: string[] = [];
    for (let i = 0; i < 25; i++) {
      const msg = await b.eval((plugin, _app, url, v, i) => plugin.joinWithPassphrase(url, v, "wrong " + i).then(() => "ok", (e: Error) => e.message), srv.url, vaultId, i);
      codes.push(msg);
      if (/429|rate limited|too many/i.test(msg)) break;
    }
    expect(codes.some((m) => /429|rate limited|too many/i.test(m))).toBe(true);
    expect(codes.filter((m) => /passphrase/.test(m)).length).toBeGreaterThan(0);
    // Legitimate join still works once the bucket refills: a join costs two
    // throttled requests (salt fetch, then the proof), so at 10/min that is
    // up to ~12 s of refill after a burst. Retry until it goes through.
    let ok = "";
    for (let i = 0; i < 20 && ok !== "ok"; i++) {
      await new Promise((r) => setTimeout(r, 4000));
      ok = await b.eval((plugin, _app, url, v) => plugin.joinWithPassphrase(url, v, "correct horse battery staple").then(() => "ok", (e: Error) => e.message), srv.url, vaultId);
    }
    expect(ok).toBe("ok");
    expect(await b.waitForFile("UI.md", "joined through the UI\n")).not.toBeNull();
  }, 120_000);
});
