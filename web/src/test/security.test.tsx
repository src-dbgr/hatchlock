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

/** Kind byte of a master re-entry and the key file choices of a master slot spec, as text. */
const MASTER_KIND = "\u0001";
const NO_KEY_FILE = "\u0000";
const THIS_KEY_FILE = "\u0001";
const PRELOADED_KEY_FILE = "\u0002";

/** The six fields of every PUT /api/vault/master as text. */
const masterFrames = (mock: ReturnType<typeof installMock>) =>
  mock.callsTo("PUT", "/api/vault/master").map((c) => parseSecretFrame(c.body, 6).map(text));

const keyFile = (content = `${DEV_KEY_FILE}\n`) => new File([content], "vault.key");

describe("security dialog: key file", () => {
  it("adds a key file only with the current master (re-entry, choice 1 with the new key, same master)", async () => {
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

    const frames = masterFrames(mock);
    expect(frames).toHaveLength(2);
    const [kind, currentKey, master, choice, newKey, next] = frames[1]!;
    expect([kind, currentKey, master, choice]).toEqual([MASTER_KIND, "", SAMPLE_MASTER, THIS_KEY_FILE]);
    expect(newKey).toMatch(/^spmk1:[A-Za-z0-9_-]{48}$/); // trimmed
    expect(next).toBe(SAMPLE_MASTER);
    expect(mock.callsTo("PUT", "/api/vault/keyfile")).toHaveLength(0);
  });

  it("replaces the key file with the current key file in the re-entry", async () => {
    const mock = installMock();
    mock.server.dir.current.setSeedKeyFile(DEV_KEY_FILE, false);
    const { user, dialog } = await openSecurity();
    await user.click(within(dialog).getByRole("button", { name: "Replace key file" }));
    await within(dialog).findByLabelText("Key text");
    await user.click(within(dialog).getByRole("checkbox", { name: "I have saved the key file" }));
    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.upload(within(dialog).getByLabelText("Current key file"), keyFile());
    await user.click(within(dialog).getByRole("button", { name: "Use new key file" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const [frame] = masterFrames(mock);
    expect(frame!.slice(0, 4)).toEqual([MASTER_KIND, DEV_KEY_FILE, SAMPLE_MASTER, THIS_KEY_FILE]);
    expect(frame![4]).not.toBe(DEV_KEY_FILE);
    expect(mock.server.dir.current.info().keyFile.required).toBe(true);
  });

  it("removes the key file with master and key file (choice 0); the old endpoints are gone", async () => {
    const mock = installMock();
    mock.server.dir.current.setSeedKeyFile(DEV_KEY_FILE, false);
    const { user, dialog } = await openSecurity();
    await user.click(within(dialog).getByRole("button", { name: "Remove key file" }));
    await user.click(within(dialog).getByRole("button", { name: "Remove key file" }));
    expect(formError()).toBe("Enter your current master passphrase.");

    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Remove key file" }));
    await waitFor(() => expect(formError()).toBe("Choose your key file."));
    expect((within(dialog).getByLabelText("Current master passphrase") as HTMLInputElement).value).toBe(SAMPLE_MASTER); // kept
    await user.upload(within(dialog).getByLabelText("Key file"), keyFile());
    await user.click(within(dialog).getByRole("button", { name: "Remove key file" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(mock.server.dir.current.info().keyFile.required).toBe(false);
    expect(masterFrames(mock)).toEqual([[MASTER_KIND, DEV_KEY_FILE, SAMPLE_MASTER, NO_KEY_FILE, "", SAMPLE_MASTER]]);

    for (const [method, path] of [["POST", "/api/vault/master"], ["PUT", "/api/vault/keyfile"], ["DELETE", "/api/vault/keyfile"]] as const) {
      const res = await mock.server.handle({
        method,
        url: path,
        headers: { authorization: "Bearer test-token", "content-type": "application/octet-stream" },
        body: Buffer.from([0, 0, 0, 0]),
      });
      expect(res.status).toBe(404);
    }
  });

  it("re-reads the state when the key file was removed meanwhile (400 SAME_MASTER: nothing would change)", async () => {
    const mock = installMock();
    mock.server.dir.current.setSeedKeyFile(DEV_KEY_FILE, false);
    const { user, dialog } = await openSecurity();
    await user.click(within(dialog).getByRole("button", { name: "Remove key file" }));
    // Meanwhile the key file was removed elsewhere.
    mock.server.dir.current.setSeedKeyFile(null, false);
    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.upload(within(dialog).getByLabelText("Key file"), keyFile());
    await user.click(within(dialog).getByRole("button", { name: "Remove key file" }));
    await within(dialog).findByText("Master passphrase only");
    expect(toasts()).toContain("This vault has no key file (any more).");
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
  it("sends the re-entry, no key file (choice 0) and the new master; passwords stay", async () => {
    const mock = installMock();
    const { user, dialog } = await openSecurity();
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    expect(within(dialog).queryByLabelText("Remove the key file from this vault")).toBeNull();
    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.type(within(dialog).getByLabelText("New master passphrase"), "a much better passphrase");
    await user.type(within(dialog).getByLabelText("Repeat new master passphrase"), "a much better passphrase");
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(toasts()).toContain("Master passphrase changed. Your passwords stay the same.");
    expect(masterFrames(mock)).toEqual([[MASTER_KIND, "", SAMPLE_MASTER, NO_KEY_FILE, "", "a much better passphrase"]]);
  });

  async function changeOnKeyFileVault(mock: ReturnType<typeof installMock>, remove: boolean) {
    const { user, dialog } = await openSecurity();
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    if (within(dialog).queryByLabelText("Key file")) await user.upload(within(dialog).getByLabelText("Key file"), keyFile());
    await user.type(within(dialog).getByLabelText("New master passphrase"), "a much better passphrase");
    await user.type(within(dialog).getByLabelText("Repeat new master passphrase"), "a much better passphrase");
    const removal = within(dialog).getByRole("checkbox", { name: "Remove the key file from this vault" });
    expect((removal as HTMLInputElement).checked).toBe(false);
    if (remove) await user.click(removal);
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    return masterFrames(mock);
  }

  it("keeps the key file of a key file vault by default: choice 1 with the same key", async () => {
    const mock = installMock();
    mock.server.dir.current.setSeedKeyFile(DEV_KEY_FILE, false);
    const frames = await changeOnKeyFileVault(mock, false);
    expect(frames).toEqual([[MASTER_KIND, DEV_KEY_FILE, SAMPLE_MASTER, THIS_KEY_FILE, DEV_KEY_FILE, "a much better passphrase"]]);
    expect(mock.server.dir.current.info().keyFile.required).toBe(true);
  });

  it("keeps a key file given at start as choice 2", async () => {
    const mock = installMock();
    mock.server.dir.current.setSeedKeyFile(DEV_KEY_FILE, true);
    const frames = await changeOnKeyFileVault(mock, false);
    expect(frames).toEqual([[MASTER_KIND, "", SAMPLE_MASTER, PRELOADED_KEY_FILE, "", "a much better passphrase"]]);
    expect(mock.server.dir.current.info().keyFile.required).toBe(true);
  });

  it("removes the key file only with the explicit option: choice 0", async () => {
    const mock = installMock();
    mock.server.dir.current.setSeedKeyFile(DEV_KEY_FILE, false);
    const frames = await changeOnKeyFileVault(mock, true);
    expect(frames).toEqual([[MASTER_KIND, DEV_KEY_FILE, SAMPLE_MASTER, NO_KEY_FILE, "", "a much better passphrase"]]);
    expect(mock.server.dir.current.info().keyFile.required).toBe(false);
  });

  it("shows a wrong key file at the key file input and keeps the new passphrase", async () => {
    const mock = installMock();
    mock.server.dir.current.setSeedKeyFile(DEV_KEY_FILE, false);
    const { user, dialog } = await openSecurity();
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.upload(within(dialog).getByLabelText("Key file"), keyFile(`spmk1:${"A".repeat(48)}`));
    await user.type(within(dialog).getByLabelText("New master passphrase"), "a much better passphrase");
    await user.type(within(dialog).getByLabelText("Repeat new master passphrase"), "a much better passphrase");
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await waitFor(() => expect(formError()).toBe("Wrong key file"));
    expect(mock.server.dir.current.info().keyFile.required).toBe(true);
    expect((within(dialog).getByLabelText("New master passphrase") as HTMLInputElement).value).toBe("a much better passphrase");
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
    expect(mock.callsTo("PUT", "/api/vault/master")).toHaveLength(0);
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
      method === "PUT" && url === "/api/vault/master"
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
    expect(mock.callsTo("PUT", "/api/vault/master")).toHaveLength(1);
    expect(screen.getByRole("dialog")).toBeTruthy();
    expect(toasts()).toEqual([]);
  });

  it("the mock refuses it like the server (400 SAME_MASTER), but not with a key file change", () => {
    const mock = installMock();
    mock.server.dir.current.seed(SAMPLE_MASTER, true);
    expect(() => mock.server.dir.current.setMaster("", SAMPLE_MASTER, null, SAMPLE_MASTER.normalize("NFD"))).toThrow(
      expect.objectContaining({ status: 400, reason: "SAME_MASTER" }),
    );
    // refused whether or not the re-entry is right, before checking it
    expect(() => mock.server.dir.current.setMaster("", "not the master", null, "not the master")).toThrow(
      expect.objectContaining({ status: 400, reason: "SAME_MASTER" }),
    );
    mock.server.dir.current.setMaster("", SAMPLE_MASTER, DEV_KEY_FILE, SAMPLE_MASTER);
    expect(mock.server.dir.current.info().keyFile.required).toBe(true);
    expect(() => mock.server.dir.current.setMaster("", SAMPLE_MASTER, null, SAMPLE_MASTER)).toThrow(
      expect.objectContaining({ status: 400, reason: "KEY_FILE_REQUIRED" }),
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

describe("copies that open with an earlier master passphrase", () => {
  const BACKUP = "/home/dev/.hatchlock/backups/vault-20261206T101500Z.db";
  const PRE_UPDATE = "/media/usb/vault-before-format-6-g7-0a1b2c3d.db";
  const HEADING = "Copies that open with an earlier master passphrase";

  it("are listed in the security dialog, all ticked, and the ticked ones are moved to the trash", async () => {
    const mock = installMock();
    mock.server.dir.current.setOldCopies([BACKUP, PRE_UPDATE]);
    const { user, dialog } = await openSecurity();
    const section = (await within(dialog).findByRole("heading", { name: HEADING })).closest("section")!;
    expect(
      within(section).getByText(
        "Each copy opens with the master passphrase (and key file) the vault had when it was made, and gives everything in the vault.",
      ),
    ).toBeTruthy();
    expect(within(section).queryByText(/may have leaked/)).toBeNull();
    const backup = within(section).getByRole("checkbox", { name: BACKUP }) as HTMLInputElement;
    const preUpdate = within(section).getByRole("checkbox", { name: PRE_UPDATE }) as HTMLInputElement;
    expect([backup.checked, preUpdate.checked]).toEqual([true, true]);

    await user.click(preUpdate);
    await user.click(within(section).getByRole("button", { name: /Move to trash/ }));
    await waitFor(() => expect(toasts()).toContain("Moved 1 copy to the trash folder."));
    const [call] = mock.callsTo("POST", "/api/vault/backups/trash");
    expect(JSON.parse(text(call!.body))).toEqual({ files: [BACKUP] });
    await waitFor(() => expect(within(dialog).queryByRole("checkbox", { name: BACKUP })).toBeNull());
    expect(within(dialog).getByRole("checkbox", { name: PRE_UPDATE })).toBeTruthy();
  });

  it("shows nothing when there are none", async () => {
    const mock = installMock();
    const { dialog } = await openSecurity();
    await waitFor(() => expect(mock.callsTo("GET", "/api/vault/backups")).toHaveLength(1));
    expect(within(dialog).queryByRole("heading", { name: HEADING })).toBeNull();
  });

  it("are offered right after a master change, with the warning about a leaked master", async () => {
    const mock = installMock();
    mock.server.dir.current.setOldCopies([BACKUP]);
    const { user, dialog } = await openSecurity();
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.type(within(dialog).getByLabelText("New master passphrase"), "a much better passphrase");
    await user.type(within(dialog).getByLabelText("Repeat new master passphrase"), "a much better passphrase");
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));

    const after = await screen.findByRole("dialog", { name: "Copies of the vault" });
    expect(toasts()).toContain("Master passphrase changed. Your passwords stay the same.");
    expect(
      within(after).getByText(
        "If you changed it because it may have leaked, moving the copies away is not enough: other copies (sync history, other backups) may exist; only a new vault with new passwords closes that.",
      ),
    ).toBeTruthy();
    await user.click(within(after).getByRole("button", { name: /Move to trash/ }));
    await waitFor(() => expect(toasts()).toContain("Moved 1 copy to the trash folder."));
    expect(within(after).queryByRole("heading", { name: HEADING })).toBeNull();
    await user.click(within(after).getByRole("button", { name: "Done" }));
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("are offered after a key file change too", async () => {
    const mock = installMock();
    mock.server.dir.current.setOldCopies([BACKUP]);
    const { user, dialog } = await openSecurity();
    await user.click(within(dialog).getByRole("button", { name: "Add key file" }));
    await within(dialog).findByLabelText("Key text");
    await user.click(within(dialog).getByRole("checkbox", { name: "I have saved the key file" }));
    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Protect vault" }));
    const after = await screen.findByRole("dialog", { name: "Copies of the vault" });
    expect(within(after).getByRole("checkbox", { name: BACKUP })).toBeTruthy();
  });

  it("stay movable on a read-only vault (moving them does not write the vault)", async () => {
    const mock = installMock({ readOnly: "NOT_WRITABLE" });
    mock.server.dir.current.setOldCopies([BACKUP]);
    const { dialog } = await openSecurity();
    const button = await within(dialog).findByRole("button", { name: /Move to trash/ });
    expect((button as HTMLButtonElement).disabled).toBe(false);
  });

  it("the mock moves only listed copies, like the server (400 otherwise, 423 when locked)", async () => {
    const mock = installMock();
    mock.server.dir.current.setOldCopies([BACKUP]);
    const send = (method: string, url: string, body?: unknown) =>
      mock.server.handle({
        method,
        url,
        headers: { authorization: "Bearer test-token", "content-type": body === undefined ? undefined : "application/json" },
        body: Buffer.from(body === undefined ? "" : JSON.stringify(body)),
      });
    expect((await send("POST", "/api/vault/backups/trash", { files: ["/etc/passwd"] })).status).toBe(400);
    expect((await send("POST", "/api/vault/backups/trash", { files: [BACKUP, "/home/dev/.hatchlock/vault.db"] })).status).toBe(400);
    expect((await send("POST", "/api/vault/backups/trash", { files: [] })).status).toBe(400);
    expect(mock.server.dir.current.listOldCopies()).toEqual([BACKUP]); // nothing was moved
    const moved = await send("POST", "/api/vault/backups/trash", { files: [BACKUP] });
    expect(JSON.parse(String(moved.body))).toEqual({ trashed: ["/home/dev/.hatchlock/.trash/vault-20261206T101500Z.db"] });
    expect(JSON.parse(String((await send("GET", "/api/vault/backups")).body))).toEqual({ files: [] });
    mock.server.dir.current.lock();
    expect((await send("GET", "/api/vault/backups")).status).toBe(423);
  });
});
