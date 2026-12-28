// @vitest-environment jsdom
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent, { type UserEvent } from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import { setLanguage } from "../i18n";
import { parseSecretFrame } from "../lib/secretFrame";
import type { MockOptions } from "../../mock/server.ts";
import { axeViolations } from "./axe";
import { installPasskeys, removePasskeys } from "./fakePasskey";
import { confirmRecoveryCode, DEV_KEY_FILE, formError, installMock, renderApp, SAMPLE_MASTER, text, toasts, waitForVault } from "./harness";

const NEW_MASTER = "violet harbour candle orbit";
const TOKEN = `spm1:${"A".repeat(60)}`;

afterEach(async () => {
  removePasskeys();
  await act(() => setLanguage("en"));
});

async function start(options: MockOptions = {}) {
  const passkeys = installPasskeys();
  const mock = installMock(options);
  const user = userEvent.setup();
  renderApp();
  return { passkeys, mock, user, vault: mock.server.dir.current };
}

async function openSecurity(user: UserEvent) {
  await waitForVault();
  await user.click(screen.getByRole("button", { name: /Security/ }));
  return screen.findByRole("dialog", { name: "Security" });
}

/** Adds the passkey `name` with the master passphrase; ends in the Security dialog. */
async function addPasskey(user: UserEvent, name = "Laptop") {
  const dialog = await openSecurity(user);
  await user.click(within(dialog).getByRole("button", { name: "Add a passkey" }));
  await user.type(await screen.findByLabelText(/Name of the passkey/), name);
  await user.type(screen.getByLabelText("Current master passphrase"), SAMPLE_MASTER);
  await user.click(screen.getByRole("button", { name: "Continue" }));
  await user.click(await screen.findByRole("button", { name: "Create the passkey" }));
}

async function added(user: UserEvent, name = "Laptop") {
  await addPasskey(user, name);
  return screen.findByRole("dialog", { name: "Security" });
}

/** Closes the Security dialog and locks the vault. */
async function lock(user: UserEvent) {
  await user.click(screen.getByRole("button", { name: "Close dialog" }));
  await user.click(screen.getByRole("button", { name: /^Lock/ }));
  await screen.findByRole("heading", { name: /Unlock/ });
}

describe("passkeys: adding one", () => {
  it("creates it, asks for it once more, and sends the output of that answer only", async () => {
    const { user, mock, passkeys, vault } = await start();
    const dialog = await added(user);
    await within(dialog).findByText("Laptop");
    expect(toasts().join()).toContain("Laptop now opens this vault.");
    expect(vault.passkeys).toHaveLength(1);

    const create = passkeys.create.mock.calls[0]![0].publicKey!;
    expect(create.rp).toEqual({ id: "localhost", name: "Hatchlock" });
    expect(create.user.name).toBe("Hatchlock · vault");
    expect(create.user.id.byteLength).toBe(16);
    expect(create.authenticatorSelection).toEqual({ userVerification: "required", residentKey: "discouraged", requireResidentKey: false });
    const get = passkeys.get.mock.calls[0]![0].publicKey!;
    expect(get.userVerification).toBe("required");
    expect(get.rpId).toBe("localhost");
    expect(get.allowCredentials).toHaveLength(1);

    const [publicPart, prf, transports] = parseSecretFrame(mock.callsTo("POST", "/api/slots/passkey")[0]!.body, 3);
    expect(parseSecretFrame(publicPart!, 3)[0]).toEqual(new Uint8Array(vault.passkeys[0]!.credentialId));
    expect(prf).toHaveLength(32);
    expect(text(transports!)).toBe('["internal"]');
    const [kind, , master, name] = parseSecretFrame(mock.callsTo("POST", "/api/slots/passkey/options")[0]!.body, 4);
    expect(kind).toEqual(Uint8Array.of(1));
    expect(text(master!)).toBe(SAMPLE_MASTER);
    expect(text(name!)).toBe("Laptop");
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
  });

  it("accepts an output at create() that is the same, and refuses a different one", async () => {
    const { user, passkeys, vault } = await start();
    passkeys.prfAtCreate = true;
    await added(user);
    expect(vault.passkeys).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: "Close dialog" }));

    passkeys.inconsistent = true;
    const dialog = await openSecurity(user);
    await user.click(within(dialog).getByRole("button", { name: "Add a passkey" }));
    await user.click(screen.getByRole("radio", { name: "Master passphrase" }));
    await user.type(screen.getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Continue" }));
    // the authenticator that has one already refuses a second one, so this is another device
    passkeys.credentials.clear();
    await user.click(await screen.findByRole("button", { name: "Create the passkey" }));
    await waitFor(() => expect(formError()).toMatch(/inconsistent results/));
    expect(vault.passkeys).toHaveLength(1);
  });

  it("names a provider without the PRF extension", async () => {
    const { user, passkeys, vault } = await start();
    passkeys.prf = false;
    await addPasskey(user);
    await waitFor(() => expect(formError()).toMatch(/does not support unlocking/));
    expect(screen.getByLabelText(/Name of the passkey/)).toBeTruthy(); // back at the form
    expect(vault.passkeys).toHaveLength(0);
  });

  it("asks only for the confirmation again when that was cancelled", async () => {
    const { user, passkeys, vault } = await start();
    passkeys.get.mockRejectedValueOnce(new DOMException("fake", "NotAllowedError"));
    await addPasskey(user);
    await waitFor(() => expect(formError()).toMatch(/was not confirmed/));
    await user.click(screen.getByRole("button", { name: "Confirm the new passkey" }));
    await screen.findByRole("dialog", { name: "Security" });
    expect(passkeys.create).toHaveBeenCalledTimes(1);
    expect(vault.passkeys).toHaveLength(1);
  });

  it("overwrites the output of create() at once, whatever happens next", async () => {
    const { user, passkeys, vault } = await start();
    passkeys.prfAtCreate = true;
    passkeys.get.mockRejectedValueOnce(new DOMException("fake", "NotAllowedError"));
    await addPasskey(user);
    await waitFor(() => expect(formError()).toMatch(/was not confirmed/));
    expect(passkeys.outputs).toHaveLength(1);
    expect(new Uint8Array(passkeys.outputs[0]!)).toEqual(new Uint8Array(32));
    // and still notices a different one after the second try
    for (const secret of passkeys.credentials.values()) secret.withUv = Buffer.alloc(32, 7);
    await user.click(screen.getByRole("button", { name: "Confirm the new passkey" }));
    await waitFor(() => expect(formError()).toMatch(/inconsistent results/));
    expect(vault.passkeys).toHaveLength(0);
    for (const output of passkeys.outputs) expect(new Uint8Array(output)).toEqual(new Uint8Array(32));
  });

  it("drops the setup on the server when the user gives up or closes the dialog", async () => {
    const { user, mock } = await start();
    const toCreate = async () => {
      const dialog = await screen.findByRole("dialog", { name: "Security" });
      await user.click(within(dialog).getByRole("button", { name: "Add a passkey" }));
      await user.type(screen.getByLabelText("Current master passphrase"), SAMPLE_MASTER);
      await user.click(screen.getByRole("button", { name: "Continue" }));
      await screen.findByRole("button", { name: "Create the passkey" });
    };
    await openSecurity(user);
    await toCreate();
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(mock.callsTo("POST", "/api/slots/passkey/cancel")).toHaveLength(1));
    await toCreate();
    await user.click(screen.getByRole("button", { name: "Close dialog" }));
    const discard = screen.queryByRole("button", { name: /Discard/ });
    if (discard !== null) await user.click(discard);
    await waitFor(() => expect(mock.callsTo("POST", "/api/slots/passkey/cancel")).toHaveLength(2));
  });

  it("does not cancel a setup that was completed", async () => {
    const { user, mock } = await start();
    await added(user);
    await user.click(screen.getByRole("button", { name: "Close dialog" }));
    expect(mock.callsTo("POST", "/api/slots/passkey/cancel")).toHaveLength(0);
  });

  it("says that the device has a passkey for this vault already", async () => {
    const { user, passkeys } = await start();
    await added(user);
    await user.click(screen.getByRole("button", { name: "Close dialog" }));
    const dialog = await openSecurity(user);
    await user.click(within(dialog).getByRole("button", { name: "Add a passkey" }));
    await user.click(screen.getByRole("button", { name: "Continue" })); // confirmed with the passkey
    await user.click(await screen.findByRole("button", { name: "Create the passkey" }));
    await waitFor(() => expect(formError()).toBe("This device or security key already has a passkey for this vault."));
    expect(passkeys.credentials.size).toBe(1);
  });

  it("is not offered in a browser without passkeys", async () => {
    installMock();
    const user = userEvent.setup();
    renderApp();
    const dialog = await openSecurity(user);
    expect((within(dialog).getByRole("button", { name: "Add a passkey" }) as HTMLButtonElement).disabled).toBe(true);
    expect(within(dialog).getByText("This browser cannot add or use passkeys here.")).toBeTruthy();
  });
});

describe("passkeys: the unlock screen", () => {
  it("unlocks only after a click, asking for the vault's own passkeys", async () => {
    const { user, mock, passkeys } = await start();
    await added(user);
    await lock(user);
    expect(passkeys.get).toHaveBeenCalledTimes(1); // the setup only
    expect(screen.getByText("Use your passkey or your master passphrase to continue.")).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    await user.click(screen.getByRole("button", { name: "Unlock with passkey" }));
    await waitForVault();
    expect(mock.callsTo("POST", "/api/unlock/passkey")).toHaveLength(1);
    expect(mock.callsTo("POST", "/api/unlock")).toHaveLength(0);
    // every output is overwritten once it is sent
    expect(passkeys.outputs).toHaveLength(2);
    for (const output of passkeys.outputs) expect(new Uint8Array(output)).toEqual(new Uint8Array(32));
  });

  it("still takes the master passphrase", async () => {
    const { user } = await start();
    await added(user);
    await lock(user);
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitForVault();
  });

  it("says what went wrong and stays locked", async () => {
    const { user, passkeys, vault } = await start();
    await added(user);
    await lock(user);
    const button = () => screen.getByRole("button", { name: "Unlock with passkey" });
    passkeys.failures.push("NotAllowedError");
    await user.click(button());
    await waitFor(() => expect(formError()).toMatch(/was not confirmed/));
    passkeys.userVerified = false;
    await user.click(button());
    await waitFor(() => expect(formError()).toMatch(/without checking a fingerprint, face or PIN/));
    passkeys.userVerified = true;
    for (const secret of passkeys.credentials.values()) secret.withUv = Buffer.alloc(32); // another device gives another output
    await user.click(button());
    await waitFor(() => expect(formError()).toMatch(/did not open the vault on this device/));
    expect(vault.state).toBe("LOCKED");
  });

  it("offers a vault without a master passphrase its passkey and the recovery code, in German too", async () => {
    const { user, vault } = await start();
    await added(user);
    await lock(user);
    vault.removeMasterForTest();
    await user.click(screen.getByRole("button", { name: "Unlock with passkey" }));
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /^Lock/ }));
    await screen.findByRole("heading", { name: /Unlock/ });
    expect(screen.queryByLabelText("Master passphrase")).toBeNull();
    expect(screen.getByRole("button", { name: "Passkey not working? Use your recovery code" })).toBeTruthy();
    await act(() => setLanguage("de"));
    expect(await screen.findByRole("button", { name: "Mit Passkey entsperren" })).toBeTruthy();
  });
});

describe("passkeys: re-entry with the user's choice", () => {
  it("shows a new recovery code after either, and hides the choice on a vault without passkeys", async () => {
    const { user, mock } = await start();
    const first = await openSecurity(user);
    await user.click(within(first).getByRole("button", { name: "Create a new recovery code" }));
    expect(screen.queryByRole("radio", { name: "Passkey" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Back" }));
    await user.click(screen.getByRole("button", { name: "Close dialog" }));

    await added(user);
    await user.click(screen.getByRole("button", { name: "Create a new recovery code" }));
    expect((screen.getByRole("radio", { name: "Passkey" }) as HTMLInputElement).checked).toBe(true);
    expect(screen.queryByLabelText("Current master passphrase")).toBeNull();
    expect(screen.getByText(/Many devices accept their password or PIN/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Show the new code" }));
    await screen.findByRole("button", { name: "I have written it down" });
    const [kind] = parseSecretFrame(mock.callsTo("POST", "/api/slots/recovery/new")[0]!.body, 3);
    expect(kind).toEqual(Uint8Array.of(2));
  });

  it("exports with a passkey", async () => {
    const { user, mock } = await start();
    await added(user);
    await user.click(screen.getByRole("button", { name: "Close dialog" }));
    await user.click(screen.getByRole("button", { name: "Import / Export" }));
    await user.click(await screen.findByRole("menuitem", { name: "Export…" }));
    const dialog = await screen.findByRole("dialog", { name: "Export entries" });
    await user.click(within(dialog).getByRole("radio", { name: /^Unencrypted|^Not encrypted|^Plain/i }));
    await user.type(within(dialog).getByLabelText(/vault name/i), "vault");
    await user.click(within(dialog).getByRole("button", { name: "Export JSON in plain text" }));
    await waitFor(() => expect(mock.callsTo("POST", "/api/export/json")).toHaveLength(1));
    expect(parseSecretFrame(mock.callsTo("POST", "/api/export/json")[0]!.body, 3)[0]).toEqual(Uint8Array.of(2));
  });
});

describe("passkeys: testing and removing", () => {
  it("tests exactly the passkey clicked", async () => {
    const { user, passkeys, vault } = await start();
    await added(user);
    vault.otherSlots = { ...vault.otherSlots, passkeys: 1 }; // another one, of another device
    const generic = vault.passkeys[0]!;
    await user.click(screen.getByRole("button", { name: "Close dialog" }));
    const dialog = await openSecurity(user);
    await user.click(await within(dialog).findByRole("button", { name: "Test Passkey 1" }));
    await waitFor(() => expect(toasts().join()).toMatch(/was not confirmed/));
    const asked = passkeys.get.mock.calls.at(-1)![0].publicKey!.allowCredentials!;
    expect(asked).toHaveLength(1);
    expect(Buffer.from(asked[0]!.id as Uint8Array)).toEqual(generic.credentialId);
  });

  it("removes one and says what stays", async () => {
    const { user, vault } = await start();
    const dialog = await added(user);
    await user.click(await within(dialog).findByRole("button", { name: "Test Laptop" }));
    await waitFor(() => expect(toasts().join()).toContain("Laptop opens this vault."));
    await user.click(within(dialog).getByRole("button", { name: "Remove Laptop" }));
    const remove = await screen.findByRole("dialog", { name: "Remove passkey?" });
    await user.click(within(remove).getByRole("button", { name: "Remove passkey" }));
    await screen.findByRole("dialog", { name: "Passkey removed" });
    expect(document.body.textContent).toContain("The passkey itself is still on your device or security key; delete it there.");
    expect(vault.passkeys).toHaveLength(0);
  });
});

describe("passkeys: a vault without a master passphrase", () => {
  async function removeMaster(user: UserEvent) {
    await added(user);
    await user.click(await screen.findByRole("button", { name: "Remove master passphrase" }));
    const dialog = await screen.findByRole("dialog", { name: "Remove master passphrase?" });
    await user.click(within(dialog).getByRole("button", { name: "Remove master passphrase" }));
  }

  it("removes it with a passkey, keeps the last passkey, and sets a new one", async () => {
    const { user, mock, vault } = await start();
    await removeMaster(user);
    await waitFor(() => expect(vault.info().slots.master).toBe(false));
    expect(parseSecretFrame(mock.callsTo("POST", "/api/vault/master/remove")[0]!.body, 3)[0]).toEqual(Uint8Array.of(2));
    await waitForVault();

    const dialog = await openSecurity(user);
    expect(within(dialog).getByText("Opened with passkeys")).toBeTruthy();
    expect(within(dialog).queryByRole("button", { name: "Add key file" })).toBeNull();
    await user.click(await within(dialog).findByRole("button", { name: "Remove Laptop" }));
    await user.click(await screen.findByRole("button", { name: "Remove passkey" }));
    await waitFor(() => expect(formError()).toMatch(/you cannot remove the last one/));
    await user.click(screen.getByRole("button", { name: "Cancel" }));

    await user.click(await screen.findByRole("button", { name: "Set a master passphrase" }));
    const form = await screen.findByRole("dialog", { name: "Set a master passphrase" });
    expect(within(form).queryByLabelText("Current master passphrase")).toBeNull();
    await user.type(within(form).getByLabelText("New master passphrase"), NEW_MASTER);
    await user.type(within(form).getByLabelText("Repeat new master passphrase"), NEW_MASTER);
    await user.click(within(form).getByRole("button", { name: "Set a master passphrase" }));
    await waitFor(() => expect(vault.info().slots.master).toBe(true));
    expect(toasts().join()).toContain("Master passphrase set.");
  });

  it("asks twice for the passphrase of a token made outside the vault", async () => {
    const { user, mock, vault } = await start();
    await removeMaster(user);
    await waitFor(() => expect(vault.info().slots.master).toBe(false));
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Import / Export" }));
    await user.click(await screen.findByRole("menuitem", { name: "Import token…" }));
    const first = await screen.findByRole("dialog", { name: "Import token" });
    await user.type(within(first).getByLabelText(/^Site/), "token.example");
    await user.type(within(first).getByLabelText(/^Token/), TOKEN);
    await user.click(within(first).getByRole("button", { name: "Import" }));
    await user.type(await screen.findByLabelText("Passphrase of the token"), NEW_MASTER);
    await user.type(screen.getByLabelText("Repeat the passphrase of the token"), "something else");
    await user.click(screen.getByRole("button", { name: "Add entry" }));
    await waitFor(() => expect(formError()).toBe("The two passphrases differ."));
    expect(mock.callsTo("POST", "/api/entries/import-with-master")).toHaveLength(0);
  });
});

describe("passkeys: a new master passphrase on a vault with a key file", () => {
  it("refuses another key file than the vault's own", async () => {
    const { user, vault } = await start();
    await added(user);
    vault.setSeedKeyFile(DEV_KEY_FILE, false);
    await user.click(screen.getByRole("button", { name: "Close dialog" }));
    window.dispatchEvent(new Event("focus")); // the tab reads the state again
    const dialog = await openSecurity(user);
    await within(dialog).findByText("Master passphrase with key file, or passkey");
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await user.upload(await screen.findByLabelText("Key file"), new File([`spmk1:${"A".repeat(48)}`], "other.key"));
    await user.type(screen.getByLabelText("New master passphrase"), NEW_MASTER);
    await user.type(screen.getByLabelText("Repeat new master passphrase"), NEW_MASTER);
    await user.click(screen.getByRole("button", { name: "Change master passphrase" }));
    await waitFor(() => expect(formError()).toBe("Wrong key file"));
    await user.upload(screen.getByLabelText("Key file"), new File([DEV_KEY_FILE], "vault.key"));
    await user.click(screen.getByRole("button", { name: "Change master passphrase" }));
    await waitFor(() => expect(toasts().join()).toContain("Master passphrase changed."));
  });
});

describe("passkeys: the recover flow", () => {
  it("may end without a master passphrase, after a passkey opened the vault", async () => {
    const { user, mock, vault } = await start();
    await added(user);
    const code = vault.currentRecoveryCode()!;
    await lock(user);
    await user.click(screen.getByRole("button", { name: "Forgot your master passphrase?" }));
    await user.type(await screen.findByLabelText("Recovery code"), code);
    await user.click(screen.getByRole("button", { name: "Continue" }));
    await user.click(await screen.findByRole("radio", { name: "Only with my passkeys, without a master passphrase" }));
    expect(screen.queryByLabelText("New master passphrase")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Test a passkey and continue" }));
    await confirmRecoveryCode(user);
    await screen.findByRole("heading", { name: "Your vault is open again" });
    expect(mock.callsTo("POST", "/api/slots/passkey/test")).toHaveLength(1);
    expect(parseSecretFrame(mock.callsTo("POST", "/api/recover/finish")[0]!.body, 5)[0]).toEqual(Uint8Array.of(3));
    expect(vault.info().slots).toMatchObject({ master: false, passkeys: 1 });
  });
});
