// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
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

describe("security dialog: the same master passphrase", () => {
  async function openChangeMaster() {
    const { user, dialog } = await openSecurity();
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    const fill = async (current: string, next: string) => {
      await user.type(within(dialog).getByLabelText("Current master passphrase"), current);
      await user.type(within(dialog).getByLabelText("New master passphrase"), next);
      await user.type(within(dialog).getByLabelText("Repeat new master passphrase"), next);
      await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    };
    return { dialog, fill };
  }

  it("is pointed out while typing and cannot be submitted, also when it differs only in Unicode normalisation", async () => {
    const mock = installMock();
    mock.server.dir.current.seed("café au lait sous la pluie", true);
    const { dialog, fill } = await openChangeMaster();
    await fill("café au lait sous la pluie", "café au lait sous la pluie");
    expect(within(dialog).getByText("This is your current master passphrase. Choose a different one.")).toBeTruthy();
    expect(within(dialog).getByRole("button", { name: "Change master passphrase" })).toHaveProperty("disabled", true);
    expect(mock.callsTo("POST", "/api/vault/master")).toHaveLength(0);
  });

  it("drops the hint as soon as the new passphrase differs", async () => {
    const mock = installMock();
    mock.server.dir.current.seed("café au lait sous la pluie", true);
    const { dialog } = await openChangeMaster();
    const user = userEvent.setup();
    await user.type(within(dialog).getByLabelText("Current master passphrase"), "café au lait sous la pluie");
    await user.type(within(dialog).getByLabelText("New master passphrase"), "café au lait sous la pluie");
    expect(within(dialog).getByText("This is your current master passphrase. Choose a different one.")).toBeTruthy();
    expect(within(dialog).getByRole("button", { name: "Change master passphrase" })).toHaveProperty("disabled", true);
    await user.type(within(dialog).getByLabelText("New master passphrase"), " et le vent");
    expect(within(dialog).queryByText("This is your current master passphrase. Choose a different one.")).toBeNull();
    expect(within(dialog).getByRole("button", { name: "Change master passphrase" })).toHaveProperty("disabled", false);
  });

  it("shows the server's SAME_MASTER refusal at the new passphrase and keeps the dialog open", async () => {
    const mock = installMock();
    mock.overrides.push((method, url) =>
      method === "POST" && url === "/api/vault/master"
        ? new Response(JSON.stringify({ error: "same", reason: "SAME_MASTER" }), {
            status: 400,
            headers: { "Content-Type": "application/json" },
          })
        : null,
    );
    const { dialog, fill } = await openChangeMaster();
    await fill(SAMPLE_MASTER, "a much better passphrase");
    await waitFor(() => expect(formError()).toBe("The new master passphrase is the same as the current one."));
    await waitFor(() => expect(document.activeElement).toBe(within(dialog).getByLabelText("New master passphrase")));
    expect(mock.callsTo("POST", "/api/vault/master")).toHaveLength(1);
    expect(screen.getByRole("dialog")).toBeTruthy();
    expect(toasts()).toEqual([]);
  });

  it("the mock refuses it like the server (400 SAME_MASTER)", () => {
    const mock = installMock();
    mock.server.dir.current.seed(SAMPLE_MASTER, true);
    expect(() => mock.server.dir.current.changeMaster("", SAMPLE_MASTER, SAMPLE_MASTER.normalize("NFD"))).toThrow(
      expect.objectContaining({ status: 400, reason: "SAME_MASTER" }),
    );
  });
});

describe("security dialog: polish", () => {
  it("a wrong current master clears only that field and keeps the new passphrase", async () => {
    installMock();
    const { user, dialog } = await openSecurity();
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await user.type(within(dialog).getByLabelText("Current master passphrase"), "not the master");
    await user.type(within(dialog).getByLabelText("New master passphrase"), "a much better passphrase");
    await user.type(within(dialog).getByLabelText("Repeat new master passphrase"), "a much better passphrase");
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await waitFor(() => expect(formError()).toBe("The current master passphrase is wrong."));
    const value = (label: string) => (within(dialog).getByLabelText(label) as HTMLInputElement).value;
    expect(value("Current master passphrase")).toBe("");
    expect(value("New master passphrase")).toBe("a much better passphrase");
    expect(value("Repeat new master passphrase")).toBe("a much better passphrase");
  });

  it("moves focus to the new view's first control when the view changes", async () => {
    const mock = installMock();
    mock.server.dir.current.setSeedKeyFile(DEV_KEY_FILE, false);
    const { user, dialog } = await openSecurity();
    expect(document.activeElement).toBe(within(dialog).getByRole("button", { name: "Replace key file" }));
    await user.click(within(dialog).getByRole("button", { name: "Remove key file" }));
    expect(document.activeElement).toBe(within(dialog).getByRole("button", { name: "Cancel" }));
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(document.activeElement).toBe(within(dialog).getByRole("button", { name: "Replace key file" }));
  });

  it("names the downloaded key file after the vault", async () => {
    installMock();
    const names: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      names.push(this.download);
    });
    const { user, dialog } = await openSecurity();
    await user.click(within(dialog).getByRole("button", { name: "Add key file" }));
    await within(dialog).findByLabelText("Key text");
    expect(names).toEqual(["vault.key"]);
    expect(within(dialog).getByText("vault.key")).toBeTruthy();
  });
});
