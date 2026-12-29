// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { parseSecretFrame } from "../lib/secretFrame";
import { keyFileBytesFromText } from "../lib/unlockFrame";
import { confirmRecoveryCode, createdMaster, DEV_KEY_FILE, formError, installMock, renderApp, SAMPLE_MASTER, text, toasts, waitForVault } from "./harness";

const FILE = "/data/HIBP downloads/pwnedpasswords.txt";
const LEAKED = "lemon river castle violin 77";

const json = (status: number, value: unknown) =>
  new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });

/** Answers the first request to this endpoint with PASSPHRASE_BREACHED, later ones as the mock does. */
function refuseOnce(mock: ReturnType<typeof installMock>, method: string, path: string) {
  let done = false;
  mock.overrides.push((m, url) => {
    if (done || m !== method || url !== path) return null;
    done = true;
    return json(400, { error: "Too weak", reason: "PASSPHRASE_BREACHED", count: 12 });
  });
}

const REFUSED = "Too weak: this passphrase appears 12 times in your Pwned Passwords file of leaked passwords. Choose another one; “Suggest a passphrase” makes one.";
const BETTER = "a much better passphrase";

describe("leak check of a new passphrase against the remembered Pwned Passwords file", () => {
  it("says that nothing is checked without a file, and sends no file", async () => {
    const mock = installMock({ initial: "uninitialized" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Create vault/ });
    expect(
      // "Check passwords" cannot be reached here: no vault is open
      screen.getByText(
        "Not checked against leaked passwords: no Pwned Passwords file is set. Once a vault is open, you can choose one in “Check passwords” for later passphrases.",
      ),
    ).toBeTruthy();
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.type(screen.getByLabelText("Repeat master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Next: your recovery code" }));
    await confirmRecoveryCode(user);
    await waitForVault();
    expect(mock.callsTo("POST", "/api/vault")[0]!.headers.get("X-Breach-File")).toBeNull();
  });

  it("sends the remembered file along and shows the refusal of a leaked master at the passphrase", async () => {
    const mock = installMock({ initial: "uninitialized", breachFile: FILE });
    let refused = false;
    mock.overrides.push((method, url) => {
      if (method !== "POST" || url !== "/api/vault" || refused) return null;
      refused = true;
      return json(400, { error: "Too weak", reason: "PASSPHRASE_BREACHED", count: 3645804 });
    });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Create vault/ });
    expect(screen.getByText("Checked against your Pwned Passwords file pwnedpasswords.txt when you continue.")).toBeTruthy();
    await user.type(screen.getByLabelText("Master passphrase"), LEAKED);
    await user.type(screen.getByLabelText("Repeat master passphrase"), LEAKED);
    await user.click(screen.getByRole("button", { name: "Next: your recovery code" }));
    await confirmRecoveryCode(user);
    await waitFor(() =>
      expect(formError()?.trim()).toBe(
        "Too weak: this passphrase appears 3,645,804 times in your Pwned Passwords file of leaked passwords. Choose another one; “Suggest a passphrase” makes one.",
      ),
    );
    const sent = mock.callsTo("POST", "/api/vault")[0]!;
    expect(sent.headers.get("X-Breach-File")).toBe(encodeURIComponent(FILE));
    expect(createdMaster(sent.body)).toBe(LEAKED);
    // back at the passphrase; the code written down stays the one the server holds
    expect(await screen.findByText(/^Your recovery code stays the same/)).toBeTruthy();
    await user.clear(screen.getByLabelText("Master passphrase"));
    await user.clear(screen.getByLabelText("Repeat master passphrase"));
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.type(screen.getByLabelText("Repeat master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Next: your recovery code" }));
    await confirmRecoveryCode(user);
    await waitForVault();
    expect(mock.callsTo("POST", "/api/slots/recovery/new")).toHaveLength(1);
    const [first, second] = mock.callsTo("POST", "/api/vault").map((c) => parseSecretFrame(c.body, 4).map(text));
    expect(second!.slice(2)).toEqual(first!.slice(2)); // the same groups of the same code
    expect(second![1]).toBe(SAMPLE_MASTER);
  });

  it("keeps the key file the user saved when the first passphrase was refused", async () => {
    const mock = installMock({ initial: "uninitialized" });
    refuseOnce(mock, "POST", "/api/vault");
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Create vault/ });
    const passphrase = async (value: string) => {
      for (const label of ["Master passphrase", "Repeat master passphrase"]) {
        await user.clear(screen.getByLabelText(label));
        await user.type(screen.getByLabelText(label), value);
      }
    };
    const saveKeyFile = async () => {
      const shown = (await screen.findByLabelText("Key text")).textContent!;
      await user.click(screen.getByRole("checkbox", { name: "I have saved the key file" }));
      return keyFileBytesFromText(shown);
    };
    await passphrase(LEAKED);
    await user.click(screen.getByRole("button", { name: /Add a key file/ }));
    await user.click(screen.getByRole("button", { name: "Create key file" }));
    const firstKey = await saveKeyFile();
    await user.click(screen.getByRole("button", { name: "Next: your recovery code" }));
    await confirmRecoveryCode(user);
    await waitFor(() => expect(formError()?.trim()).toBe(REFUSED));
    // back at the form, the saved key file is still the vault's: shown as saved, no second one is made
    await passphrase(SAMPLE_MASTER);
    expect(keyFileBytesFromText(screen.getByLabelText("Key text").textContent!)).toEqual(firstKey);
    expect(screen.getByRole<HTMLInputElement>("checkbox", { name: "I have saved the key file" }).checked).toBe(true);
    await user.click(screen.getByRole("button", { name: "Next: your recovery code" }));
    await confirmRecoveryCode(user);
    await waitForVault();
    const sent = mock.callsTo("POST", "/api/vault").map((c) => parseSecretFrame(c.body, 4)[0]);
    expect(sent).toEqual([firstKey, firstKey]);
    expect(mock.callsTo("POST", "/api/keyfile/new")).toHaveLength(1);
    expect(mock.callsTo("POST", "/api/slots/recovery/new")).toHaveLength(1); // the code stayed the same
  });

  it("sends no key file once the user decides against it after a refusal", async () => {
    const mock = installMock({ initial: "uninitialized" });
    refuseOnce(mock, "POST", "/api/vault");
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Create vault/ });
    const passphrase = async (value: string) => {
      for (const label of ["Master passphrase", "Repeat master passphrase"]) {
        await user.clear(screen.getByLabelText(label));
        await user.type(screen.getByLabelText(label), value);
      }
    };
    await passphrase(LEAKED);
    await user.click(screen.getByRole("button", { name: /Add a key file/ }));
    await user.click(screen.getByRole("button", { name: "Create key file" }));
    const dropped = (await screen.findByLabelText("Key text")).textContent;
    await user.click(screen.getByRole("checkbox", { name: "I have saved the key file" }));
    await user.click(screen.getByRole("button", { name: "Next: your recovery code" }));
    await confirmRecoveryCode(user);
    await waitFor(() => expect(formError()?.trim()).toBe(REFUSED));
    await passphrase(SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: /without a key file|don.t use/i }));
    // asked for again it is a new one
    await user.click(screen.getByRole("button", { name: "Create key file" }));
    expect((await screen.findByLabelText("Key text")).textContent).not.toBe(dropped);
    await user.click(screen.getByRole("button", { name: /without a key file|don.t use/i }));
    await user.click(screen.getByRole("button", { name: "Next: your recovery code" }));
    await confirmRecoveryCode(user);
    await waitForVault();
    const keys = mock.callsTo("POST", "/api/vault").map((c) => parseSecretFrame(c.body, 4)[0]!.length);
    expect(keys[0]).toBeGreaterThan(0);
    expect(keys[1]).toBe(0);
  });

  it("goes on when the file cannot be used, and says the check was skipped and why", async () => {
    const mock = installMock({ breachFile: FILE });
    mock.overrides.push((method, url) =>
      method === "PUT" && url === "/api/vault/master"
        ? new Response(null, { status: 204, headers: { "X-Breach-Check": "skipped", "X-Breach-Check-Problem": "notAFile" } })
        : null,
    );
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /Security/ }));
    const dialog = await screen.findByRole("dialog", { name: "Security" });
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.type(within(dialog).getByLabelText("New master passphrase"), "a much better passphrase");
    await user.type(within(dialog).getByLabelText("Repeat new master passphrase"), "a much better passphrase");
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await waitFor(() =>
      expect(toasts()).toContain(
        `The leak check was skipped: ${FILE} is not a file. Choose the file again in “Check passwords”.`,
      ),
    );
    expect(mock.callsTo("PUT", "/api/vault/master")[0]!.headers.get("X-Breach-File")).toBe(encodeURIComponent(FILE));
  });

  it("shows the refusal of a leaked new master in the recover flow at the passphrase, then goes on", async () => {
    const mock = installMock({ initial: "locked", breachFile: FILE });
    refuseOnce(mock, "POST", "/api/recover/finish");
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    await user.click(screen.getByRole("button", { name: "Forgot your master passphrase?" }));
    await user.type(await screen.findByLabelText("Recovery code"), mock.server.dir.current.currentRecoveryCode()!);
    await user.click(screen.getByRole("button", { name: "Continue" }));
    await screen.findByRole("heading", { name: "Choose a new master passphrase" });
    await user.type(screen.getByLabelText("New master passphrase"), LEAKED);
    await user.type(screen.getByLabelText("Repeat new master passphrase"), LEAKED);
    await user.click(screen.getByRole("button", { name: "Next: your new recovery code" }));
    await confirmRecoveryCode(user);
    await screen.findByRole("heading", { name: "Choose a new master passphrase" });
    await waitFor(() => expect(formError()?.trim()).toBe(REFUSED));
    expect(mock.callsTo("POST", "/api/recover/finish")[0]!.headers.get("X-Breach-File")).toBe(encodeURIComponent(FILE));
    await user.clear(screen.getByLabelText("New master passphrase"));
    await user.clear(screen.getByLabelText("Repeat new master passphrase"));
    await user.type(screen.getByLabelText("New master passphrase"), BETTER);
    await user.type(screen.getByLabelText("Repeat new master passphrase"), BETTER);
    await user.click(screen.getByRole("button", { name: "Next: your new recovery code" }));
    await confirmRecoveryCode(user);
    await screen.findByRole("heading", { name: "Your vault is open again" });
  });

  it("shows the refusal of a leaked master in the re-key at the new passphrase", async () => {
    const mock = installMock({ breachFile: FILE });
    refuseOnce(mock, "POST", "/api/vault/rekey/new");
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /Security/ }));
    const security = await screen.findByRole("dialog", { name: "Security" });
    await user.click(within(security).getByRole("button", { name: "Something leaked…" }));
    const dialog = await screen.findByRole("dialog", { name: "Something leaked?" });
    await user.click(within(dialog).getByRole("radio", { name: /A copy of the vault file may be elsewhere/ }));
    await user.click(within(dialog).getByRole("button", { name: "Continue" }));
    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.type(within(dialog).getByLabelText("New master passphrase"), LEAKED);
    await user.type(within(dialog).getByLabelText("Repeat new master passphrase"), LEAKED);
    await user.click(within(dialog).getByRole("button", { name: "Continue to the new recovery code" }));
    await waitFor(() => expect(formError()?.trim()).toBe(REFUSED));
    expect(mock.callsTo("POST", "/api/vault/rekey/new")[0]!.headers.get("X-Breach-File")).toBe(encodeURIComponent(FILE));
    expect(mock.callsTo("POST", "/api/vault/rekey")).toHaveLength(0);
    expect(screen.getByRole("dialog", { name: "Something leaked?" })).toBeTruthy();
  });

  it("shows the refusal of a leaked export passphrase in the export dialog", async () => {
    const mock = installMock({ breachFile: FILE });
    refuseOnce(mock, "POST", "/api/export/json-age");
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Import / Export" }));
    await user.click(await screen.findByRole("menuitem", { name: "Export…" }));
    const dialog = await screen.findByRole("dialog", { name: "Export entries" });
    expect(within(dialog).getByText("Checked against your Pwned Passwords file pwnedpasswords.txt when you continue.")).toBeTruthy();
    await user.type(within(dialog).getByLabelText("Export passphrase"), LEAKED);
    await user.type(within(dialog).getByLabelText("Repeat export passphrase"), LEAKED);
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Export encrypted file" }));
    await waitFor(() => expect(formError()?.trim()).toBe(REFUSED));
    expect(mock.callsTo("POST", "/api/export/json-age")[0]!.headers.get("X-Breach-File")).toBe(encodeURIComponent(FILE));
    expect(screen.getByRole("dialog", { name: "Export entries" })).toBeTruthy();
  });

  it("points to Check passwords where it can be reached, in an open vault", async () => {
    installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /Security/ }));
    const dialog = await screen.findByRole("dialog", { name: "Security" });
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    expect(
      within(dialog).getByText("Not checked against leaked passwords: no Pwned Passwords file is set (see “Check passwords”)."),
    ).toBeTruthy();
  });

  it("names the file the app remembers now, not the one when the page opened", async () => {
    const mock = installMock({ breachFile: FILE });
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    mock.server.breachFile = "/data/other.txt"; // read again on use, not only when mounted
    const asked = mock.callsTo("GET", "/api/state").length;
    window.dispatchEvent(new Event("focus"));
    await waitFor(() => expect(mock.callsTo("GET", "/api/state").length).toBeGreaterThan(asked));
    await user.click(screen.getByRole("button", { name: /Security/ }));
    const dialog = await screen.findByRole("dialog", { name: "Security" });
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    expect(within(dialog).getByText("Checked against your Pwned Passwords file other.txt when you continue.")).toBeTruthy();
    const note = within(dialog).getByText(/^Checked against your Pwned Passwords file/);
    expect(within(dialog).getByLabelText("New master passphrase").getAttribute("aria-describedby")).toContain(note.id);
  });

  it("does not promise a check when only the key file may change", async () => {
    const mock = installMock({ breachFile: FILE });
    mock.server.dir.current.setSeedKeyFile(DEV_KEY_FILE, false);
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /Security/ }));
    const dialog = await screen.findByRole("dialog", { name: "Security" });
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    const always = "Checked against your Pwned Passwords file pwnedpasswords.txt when you continue.";
    const ifChanged =
      "Checked against your Pwned Passwords file pwnedpasswords.txt when you continue, unless you keep the current master passphrase.";
    const removal = within(dialog).getByRole("checkbox", { name: "Remove the key file from this vault" });
    expect(within(dialog).getByText(always)).toBeTruthy();
    await user.click(removal);
    expect(within(dialog).getByText(ifChanged)).toBeTruthy();
    expect(within(dialog).queryByText(always)).toBeNull();
    await user.click(removal);
    expect(within(dialog).getByText(always)).toBeTruthy();
  });
});
