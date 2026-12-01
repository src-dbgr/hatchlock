// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { parseSecretFrame } from "../lib/secretFrame";
import { DEV_KEY_FILE, escape, formError, installMock, renderApp, SAMPLE_MASTER, text, toasts, waitForVault } from "./harness";

async function openSecurity() {
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await user.click(screen.getByRole("button", { name: /Security/ }));
  const dialog = await screen.findByRole("dialog", { name: "Security" });
  return { user, dialog };
}

describe("security dialog: key file", () => {
  it("adds a key file only with the current master (frame: key file, master)", async () => {
    const mock = installMock();
    const { user, dialog } = await openSecurity();
    await user.click(within(dialog).getByRole("button", { name: "Add key file" }));
    await within(dialog).findByLabelText("Key text");
    await user.click(within(dialog).getByRole("checkbox", { name: "I have saved the key file" }));

    await user.type(within(dialog).getByLabelText("Current master passphrase"), "not the master");
    await user.click(within(dialog).getByRole("button", { name: "Protect vault" }));
    await waitFor(() => expect(formError()).toBe("The master passphrase is wrong."));
    expect(mock.server.dir.current.info().keyFile.required).toBe(false);

    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Protect vault" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(mock.server.dir.current.info().keyFile.required).toBe(true);

    const calls = mock.callsTo("PUT", "/api/vault/keyfile");
    expect(calls).toHaveLength(2);
    const [keyFile, master] = parseSecretFrame(calls[1]!.body, 2).map(text);
    expect(keyFile).toMatch(/^spmk1:[A-Za-z0-9_-]{48}$/); // trimmed
    expect(master).toBe(SAMPLE_MASTER);
  });

  it("removes the key file with the master; 409 NO_KEY_FILE re-reads the state", async () => {
    const mock = installMock();
    mock.server.dir.current.setSeedKeyFile(DEV_KEY_FILE, false);
    const { user, dialog } = await openSecurity();
    await user.click(within(dialog).getByRole("button", { name: "Remove key file" }));
    await user.click(within(dialog).getByRole("button", { name: "Remove key file" }));
    expect(formError()).toBe("Enter your current master passphrase.");

    // Meanwhile the key file was removed elsewhere.
    mock.server.dir.current.setSeedKeyFile(null, false);
    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Remove key file" }));
    await within(dialog).findByText("Master passphrase only");
    expect(toasts()).toContain("This vault has no key file (any more).");
    const [call] = mock.callsTo("DELETE", "/api/vault/keyfile");
    expect(parseSecretFrame(call!.body, 1).map(text)).toEqual([SAMPLE_MASTER]);
  });

  it("asks before Escape discards the newly generated key file", async () => {
    installMock();
    const { user, dialog } = await openSecurity();
    await user.click(within(dialog).getByRole("button", { name: "Add key file" }));
    await within(dialog).findByLabelText("Key text");
    escape(dialog);
    expect(within(dialog).getByText(/Discard your changes\?/)).toBeTruthy();
  });
});

describe("security dialog: change master", () => {
  it("sends key file (empty), current and new master; passwords stay", async () => {
    const mock = installMock();
    const { user, dialog } = await openSecurity();
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.type(within(dialog).getByLabelText("New master passphrase"), "a much better passphrase");
    await user.type(within(dialog).getByLabelText("Repeat new master passphrase"), "a much better passphrase");
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(toasts()).toContain("Master passphrase changed. Your passwords stay the same.");
    const [call] = mock.callsTo("POST", "/api/vault/master");
    expect(parseSecretFrame(call!.body, 3).map(text)).toEqual(["", SAMPLE_MASTER, "a much better passphrase"]);
  });
});
