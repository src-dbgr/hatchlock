// End-to-end check of passkeys: the real app (hardened JVM, real Argon2id) in a real Chrome with a virtual
// authenticator that implements the PRF extension (Chrome DevTools Protocol, WebAuthn domain). Opt-in, not part of
// the build: it needs Playwright, which is no dependency of this project, and about 1.5 GB of free memory.
//
//   mvn -B -DskipTests package                 (builds target/hatchlock.jar and the test classes)
//   node web/e2e/passkeys.mjs
//
// Environment:
//   NODE_PATH           a folder with Playwright, if it is not installed where Node finds it
//   HATCHLOCK_E2E_JAVA    the java to use (default: java)
//   HATCHLOCK_E2E_CHROME  the Chrome or Chromium to use (default: the one of Playwright)
//
// The app runs with a temporary home folder, which is deleted at the end.
import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const { chromium } = createRequire(import.meta.url)("playwright");
const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const MASTER = "correct horse battery staple";
const NEW_MASTER = "violet harbour candle orbit";
const home = mkdtempSync(join(tmpdir(), "hatchlock-e2e-"));

/** Starts the app; resolves to its process and the address with the session token. */
function startApp() {
  const app = spawn(process.env.HATCHLOCK_E2E_JAVA ?? "java",
    ["-cp", [join(root, "target/test-classes"), join(root, "target/hatchlock.jar")].join(delimiter), "app.hatchlock.AppInFolder", home, "--no-browser"],
    { stdio: ["ignore", "pipe", "inherit"] });
  return new Promise((done, failed) => {
    let out = "";
    app.on("error", failed);
    app.on("exit", (code) => failed(new Error(`the app ended with ${code}:\n${out}`)));
    app.stdout.on("data", (chunk) => {
      out += chunk;
      const url = /http:\/\/localhost:\d+\/#token=\S+/.exec(out);
      if (url !== null) done({ app, url: url[0] });
    });
  });
}

const stopApp = (app) =>
  new Promise((done) => {
    app.removeAllListeners("exit");
    app.on("exit", done);
    app.kill("SIGTERM");
  });

let checks = 0;
function ok(what) {
  checks++;
  console.log(`ok ${checks} - ${what}`);
}

let running = null;
const browser = await chromium.launch(process.env.HATCHLOCK_E2E_CHROME ? { executablePath: process.env.HATCHLOCK_E2E_CHROME } : {});
try {
  running = await startApp();
  const page = await (await browser.newContext({ locale: "en-GB" })).newPage();
  const complaints = [];
  page.on("pageerror", (err) => complaints.push(String(err)));
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable", { enableUI: false });
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      ctap2Version: "ctap2_1",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      hasPrf: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  const button = (name, exact = true) => page.getByRole("button", { name, exact });
  const heading = (name) => page.getByRole("heading", { name });
  const inVault = () => heading(/Passwords/).waitFor();
  const lock = async () => {
    await button("Lock").click();
    await heading(/Unlock/).waitFor();
  };
  /** A request to the API from outside the page, as the page would send it. */
  const api = async (method, path, body) => {
    const { origin, hash } = new URL(running.url);
    return fetch(origin + path, {
      method,
      headers: { Authorization: `Bearer ${hash.slice("#token=".length)}`, ...(body ? { "Content-Type": "application/octet-stream" } : {}) },
      ...(body ? { body } : {}),
    });
  };
  const state = async () => (await api("GET", "/api/state")).json();

  // ---- a new vault
  await page.goto(running.url);
  await heading(/Create vault/).waitFor();
  await page.getByLabel("Master passphrase", { exact: true }).fill(MASTER);
  await page.getByLabel("Repeat master passphrase", { exact: true }).fill(MASTER);
  await button("Next: your recovery code").click();
  await button("I have written it down").waitFor();
  const groups = await page.locator(".recovery-sheet .recovery-group").allTextContents();
  await button("I have written it down").click();
  for (const label of await page.locator(".recovery-confirm label").allTextContents()) {
    await page.getByLabel(label, { exact: true }).fill(groups[Number(/\d+/.exec(label)[0]) - 1]);
  }
  await page.locator("form.recovery-steps button[type=submit]").click();
  await inVault();
  ok("a vault with a master passphrase and a recovery code");

  // ---- add a passkey
  await button(/Security/, false).click();
  await button("Add a passkey").click();
  await page.getByLabel(/Name of the passkey/).fill("Virtual key");
  await page.getByLabel("Current master passphrase", { exact: true }).fill(MASTER);
  await button("Continue").click();
  await button("Create the passkey").click();
  await page.getByText("Virtual key now opens this vault.").waitFor();
  const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
  assert.equal(credentials.length, 1);
  assert.equal(credentials[0].rpId, "localhost");
  assert.equal((await state()).slots.passkeys, 1);
  ok("a passkey is created and confirmed with create(), then get()");

  await button("Test Virtual key").click();
  await page.getByText("Virtual key opens this vault.").waitFor();
  ok("the test action opens its slot");
  await button("Close dialog").click();

  // ---- unlock
  await lock();
  await button("Unlock with passkey").click();
  await inVault();
  assert.equal((await state()).state, "UNLOCKED");
  ok("the passkey unlocks the vault");

  // A browser that does not insist on user verification: the server refuses the answer. Chrome itself asks for the
  // PRF output only with user verification, so the answer without it brings 32 zero bytes instead.
  const answer = async (prf) => {
    const options = await (await api("POST", "/api/passkey/options")).json();
    const parts = await page.evaluate(async ({ challenge, credentials: [known], withPrf }) => {
      const bytes = (text) => Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
      const got = await navigator.credentials.get({
        publicKey: {
          challenge: bytes(challenge),
          rpId: "localhost",
          allowCredentials: [{ type: "public-key", id: bytes(known.id) }],
          userVerification: withPrf ? "required" : "discouraged",
          extensions: withPrf ? { prf: { eval: { first: bytes(known.prfSalt) } } } : {},
        },
      });
      const prf = got.getClientExtensionResults().prf?.results?.first ?? new ArrayBuffer(32);
      return [got.rawId, got.response.authenticatorData, got.response.clientDataJSON, prf].map((part) => [...new Uint8Array(part)]);
    }, { ...options, withPrf: prf });
    return parts.map((part) => Buffer.from(part));
  };
  const frame = (...fields) => Buffer.concat(fields.flatMap((field) => {
    const length = Buffer.alloc(4);
    length.writeUInt32BE(field.length);
    return [length, field];
  }));
  const unlockWith = ([id, authenticatorData, clientData, prf]) => api("POST", "/api/unlock/passkey", frame(frame(id, authenticatorData, clientData), prf));
  // ---- requests from outside the page
  await lock();
  const verified = await answer(true);
  assert.equal(verified[1][32] & 0x04, 0x04);
  assert.equal((await unlockWith(verified)).status, 204);
  assert.equal((await api("POST", "/api/lock")).status, 204);
  const replayed = await unlockWith(verified);
  assert.equal(replayed.status, 400);
  assert.equal((await replayed.json()).what, "challenge");
  ok("the same request with user verification is accepted once, and never again");

  // ---- the same passkey at another port
  const former = new URL(running.url).port;
  await stopApp(running.app);
  running = await startApp();
  assert.notEqual(new URL(running.url).port, former);
  await page.goto("about:blank");
  await page.goto(running.url);
  await heading(/Unlock/).waitFor();
  await button("Unlock with passkey").click();
  await inVault();
  ok("after a restart on another port the passkey still unlocks");

  // ---- without a master passphrase
  await button(/Security/, false).click();
  await button("Remove master passphrase").click();
  await page.getByRole("dialog", { name: "Remove master passphrase?" }).getByRole("button", { name: "Remove master passphrase" }).click();
  await page.getByText("Master passphrase removed.").waitFor();
  assert.equal((await state()).slots.master, false);
  if (await page.getByRole("dialog").count() > 0) await button("Close dialog").click();
  await lock();
  assert.equal(await page.getByLabel("Master passphrase", { exact: true }).count(), 0);
  await button("Unlock with passkey").click();
  await inVault();
  ok("a vault without a master passphrase opens with the passkey");

  await button(/Security/, false).click();
  await button("Set a master passphrase").click();
  await page.getByLabel("New master passphrase", { exact: true }).fill(NEW_MASTER);
  await page.getByLabel("Repeat new master passphrase", { exact: true }).fill(NEW_MASTER);
  await page.getByRole("dialog").getByRole("button", { name: "Set a master passphrase" }).click();
  await page.getByText("Master passphrase set.").waitFor();
  assert.equal((await state()).slots.master, true);
  if (await page.getByRole("dialog").count() > 0) await button("Close dialog").click();
  ok("a master passphrase is set again with the passkey");

  // ---- user verification off (last: after some failed attempts a real or virtual authenticator blocks it)
  await lock();
  await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
  await button("Unlock with passkey").click();
  await page.getByText(/The passkey was not confirmed/).waitFor();
  assert.equal((await state()).state, "LOCKED");
  ok("without user verification the browser gives no answer, and the vault stays locked");

  const unverified = await answer(false);
  assert.equal(unverified[1][32] & 0x04, 0, "the UV flag is not set");
  const refused = await unlockWith(unverified);
  assert.equal(refused.status, 400);
  assert.deepEqual(await refused.json().then(({ reason, what }) => ({ reason, what })), { reason: "PASSKEY_CHECK_FAILED", what: "userVerification" });
  assert.equal((await state()).state, "LOCKED");
  ok("the server refuses an answer without user verification");

  await page.getByLabel("Master passphrase", { exact: true }).fill(NEW_MASTER);
  await button("Unlock").click();
  await inVault();

  // ---- remove it
  await button(/Security/, false).click();
  await button("Remove Virtual key").click();
  await page.getByRole("radio", { name: "Master passphrase" }).check();
  await page.getByLabel("Current master passphrase", { exact: true }).fill(NEW_MASTER);
  await button("Remove passkey").click();
  await page.getByRole("dialog", { name: "Passkey removed" }).waitFor();
  await button("Done").click();
  await lock();
  assert.equal(await button("Unlock with passkey").count(), 0);
  await page.getByLabel("Master passphrase", { exact: true }).fill(NEW_MASTER);
  await button("Unlock").click();
  await inVault();
  ok("the removed passkey is gone; the new master passphrase unlocks");

  assert.deepEqual(complaints, []);
  console.log(`${checks} checks passed`);
} catch (err) {
  const page = browser.contexts()[0]?.pages()[0];
  if (page && process.env.HATCHLOCK_E2E_SCREENSHOT) await page.screenshot({ path: process.env.HATCHLOCK_E2E_SCREENSHOT });
  throw err;
} finally {
  await browser.close();
  if (running !== null) await stopApp(running.app);
  rmSync(home, { recursive: true, force: true });
}
