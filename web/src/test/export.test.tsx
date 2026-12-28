// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { parseSecretFrame } from "../lib/secretFrame";
import type { MockOptions } from "../../mock/server.ts";
import { DEV_KEY_FILE, formError, installMock, renderApp, SAMPLE_MASTER, text, toasts, waitForVault } from "./harness";

/** The kind byte of a master re-entry (0x01) as text. */
const KIND_MASTER = "\u0001";

async function openExport(options: MockOptions = {}) {
  const mock = installMock(options);
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await user.click(screen.getByRole("button", { name: "Import / Export" }));
  await user.click(await screen.findByRole("menuitem", { name: "Export…" }));
  const dialog = await screen.findByRole("dialog", { name: "Export entries" });
  return { mock, user, dialog };
}

/** Captures what the dialog offers as a download (the Blob given to createObjectURL). */
function captureDownloads() {
  const blobs: Blob[] = [];
  const names: string[] = [];
  vi.spyOn(URL, "createObjectURL").mockImplementation((blob) => {
    blobs.push(blob as Blob);
    return "blob:test";
  });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    names.push(this.download);
  });
  return { blobs, names };
}

describe("export", () => {
  it("exports an encrypted file with a strong export passphrase and the master", async () => {
    const { mock, user, dialog } = await openExport();
    const downloads = captureDownloads();
    expect((within(dialog).getByLabelText(/Encrypted \(\.age, recommended\)/) as HTMLInputElement).checked).toBe(true);

    // too weak for the strength rule shared with the master passphrase
    await user.type(within(dialog).getByLabelText("Export passphrase"), "password1234");
    await user.type(within(dialog).getByLabelText("Repeat export passphrase"), "password1234");
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Export encrypted file" }));
    await waitFor(() => expect(formError()).toMatch(/could guess it/));
    expect(mock.callsTo("POST", "/api/export/json-age")).toHaveLength(0);

    await user.click(within(dialog).getByRole("button", { name: "Suggest a passphrase" }));
    const suggested = await waitFor(() => {
      const value = (within(dialog).getByLabelText("Export passphrase") as HTMLInputElement).value;
      expect(value).toMatch(/^[a-z]+(-[a-z]+){5,}$/);
      return value;
    });
    await user.click(within(dialog).getByRole("button", { name: "Export encrypted file" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    const call = mock.callsTo("POST", "/api/export/json-age")[0]!;
    expect(parseSecretFrame(call.body, 4).map(text)).toEqual([KIND_MASTER, "", SAMPLE_MASTER, suggested]);
    expect(downloads.names).toHaveLength(1);
    expect(downloads.names[0]).toMatch(/^hatchlock-vault-\d{4}-\d{2}-\d{2}\.json\.age$/);
    const file = await downloads.blobs[0]!.text();
    expect(file.startsWith("age-encryption.org/v1\n-> scrypt ")).toBe(true);
    expect(toasts().some((t) => /^Exported \d+ entries to hatchlock-vault-.*\.json\.age/.test(t))).toBe(true);
  });

  it("rates the export passphrase with the same bands, names the export file and accepts Fair with a warning", async () => {
    const { mock, user, dialog } = await openExport();
    captureDownloads();
    await user.type(within(dialog).getByLabelText("Export passphrase"), "summer2024!!");
    await user.type(within(dialog).getByLabelText("Repeat export passphrase"), "summer2024!!");
    expect(await within(dialog).findByText("Strength: Fair")).toBeTruthy();
    expect(
      within(dialog).getByText(
        "Fair is accepted, but someone with a copy of your export file could guess it with enough effort. " +
          "Try “Suggest a passphrase”.",
      ),
    ).toBeTruthy();
    expect(within(dialog).queryByText(/vault file/)).toBeNull();
    expect(dialog.textContent).not.toMatch(/stole your|computers?\b|years|per guess|scrypt run/); // verdict only
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Export encrypted file" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(parseSecretFrame(mock.callsTo("POST", "/api/export/json-age")[0]!.body, 4).map(text)).toEqual([KIND_MASTER, "", SAMPLE_MASTER, "summer2024!!"]);
  });

  it("points out an export passphrase that equals the master, without refusing it", async () => {
    const { user, dialog } = await openExport();
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.type(within(dialog).getByLabelText("Export passphrase"), SAMPLE_MASTER);
    expect(await within(dialog).findByText(/This is the master passphrase you typed below/)).toBeTruthy();
    expect((within(dialog).getByRole("button", { name: "Export encrypted file" }) as HTMLButtonElement).disabled).toBe(false);
  });

  it("asks again for a wrong master passphrase", async () => {
    const { mock, user, dialog } = await openExport();
    captureDownloads();
    await user.click(within(dialog).getByRole("button", { name: "Suggest a passphrase" }));
    await waitFor(() => expect((within(dialog).getByLabelText("Repeat export passphrase") as HTMLInputElement).value).not.toBe(""));
    await user.type(within(dialog).getByLabelText("Master passphrase"), "not the master at all");
    await user.click(within(dialog).getByRole("button", { name: "Export encrypted file" }));
    await waitFor(() => expect(formError()).toBe("The master passphrase is wrong."));
    expect(mock.callsTo("POST", "/api/export/json-age")).toHaveLength(1);
    expect((within(dialog).getByLabelText("Master passphrase") as HTMLInputElement).value).toBe("");
    expect(screen.getByRole("dialog", { name: "Export entries" })).toBeTruthy();
  });

  it("exports plain CSV only after the vault name is typed", async () => {
    const { mock, user, dialog } = await openExport();
    const downloads = captureDownloads();
    await user.click(within(dialog).getByLabelText(/Logins and notes \(CSV\)/));
    await user.click(within(dialog).getByLabelText(/Unencrypted/));
    expect(within(dialog).getByText(/all passwords in plain text/)).toBeTruthy();
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.type(within(dialog).getByLabelText(/Type the vault name/), "wrong");
    await user.click(within(dialog).getByRole("button", { name: "Export CSV in plain text" }));
    expect(formError()).toBe("Type the vault name (vault) to confirm the export in plain text.");
    expect(mock.callsTo("POST", "/api/export/csv")).toHaveLength(0);

    await user.clear(within(dialog).getByLabelText(/Type the vault name/));
    await user.type(within(dialog).getByLabelText(/Type the vault name/), "vault");
    await user.click(within(dialog).getByRole("button", { name: "Export CSV in plain text" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(parseSecretFrame(mock.callsTo("POST", "/api/export/csv")[0]!.body, 3).map(text)).toEqual([KIND_MASTER, "", SAMPLE_MASTER]);
    expect(downloads.names[0]).toMatch(/^hatchlock-vault-\d{4}-\d{2}-\d{2}\.csv$/);
    expect((await downloads.blobs[0]!.text()).startsWith("folder,favorite,type,name,notes,fields,")).toBe(true);
    expect(toasts().some((t) => t.includes("delete it"))).toBe(true);
  });

  it("asks for the key file of a key file vault and sends it in the re-entry", async () => {
    const { mock, user, dialog } = await openExport({ keyFile: "required", initial: "unlocked" });
    captureDownloads();
    await user.click(within(dialog).getByLabelText(/Logins and notes \(CSV\)/));
    await user.click(within(dialog).getByLabelText(/Unencrypted/));
    await user.type(within(dialog).getByLabelText(/Type the vault name/), "vault");
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Export CSV in plain text" }));
    await waitFor(() => expect(formError()).toBe("Choose your key file."));
    expect(mock.callsTo("POST", "/api/export/csv")).toHaveLength(0);

    await user.upload(within(dialog).getByLabelText("Key file"), new File([`${DEV_KEY_FILE}\n`], "vault.key"));
    await user.click(within(dialog).getByRole("button", { name: "Export CSV in plain text" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const fields = parseSecretFrame(mock.callsTo("POST", "/api/export/csv")[0]!.body, 3).map(text);
    expect(fields).toEqual([KIND_MASTER, DEV_KEY_FILE, SAMPLE_MASTER]); // trimmed
  });

  it("shows the key file picker after the server asks for the key file (a preloaded one is wrong or gone)", async () => {
    const { mock, user, dialog } = await openExport({ keyFile: "preloaded", initial: "unlocked" });
    captureDownloads();
    expect(within(dialog).queryByLabelText("Key file")).toBeNull();
    mock.server.dir.current.preloadedKeyFile = null; // the server no longer has it
    await user.click(within(dialog).getByLabelText(/Logins and notes \(CSV\)/));
    await user.click(within(dialog).getByLabelText(/Unencrypted/));
    await user.type(within(dialog).getByLabelText(/Type the vault name/), "vault");
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Export CSV in plain text" }));
    await waitFor(() => expect(formError()).toBe("This vault needs its key file"));
    expect(within(dialog).getByLabelText("Key file")).toBeTruthy();
  });

  it("stays available on a read-only vault", async () => {
    const { mock, user, dialog } = await openExport({ readOnly: "NOT_WRITABLE" });
    captureDownloads();
    await user.click(within(dialog).getByLabelText(/Logins and notes \(CSV\)/));
    await user.click(within(dialog).getByLabelText(/Unencrypted/));
    await user.type(within(dialog).getByLabelText(/Type the vault name/), "vault");
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Export CSV in plain text" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(mock.callsTo("POST", "/api/export/csv")).toHaveLength(1);
    expect(toasts().some((t) => /^Exported \d+ entries/.test(t))).toBe(true);
  });
});

describe("import of an encrypted export", () => {
  it("asks for the passphrase, previews and imports through /api/import/encrypted", async () => {
    const { mock, user, dialog: exportDialog } = await openExport();
    const downloads = captureDownloads();
    await user.click(within(exportDialog).getByRole("button", { name: "Suggest a passphrase" }));
    const passphrase = await waitFor(() => {
      const value = (within(exportDialog).getByLabelText("Export passphrase") as HTMLInputElement).value;
      expect(value).not.toBe("");
      return value;
    });
    await user.type(within(exportDialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(exportDialog).getByRole("button", { name: "Export encrypted file" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const file = new File([await downloads.blobs[0]!.text()], "hatchlock-vault-2026-12-05.csv.age");

    await user.click(screen.getByRole("button", { name: "Import / Export" }));
    await user.click(await screen.findByRole("menuitem", { name: "Import from a file…" }));
    const dialog = await screen.findByRole("dialog", { name: "Import from a file" });
    await user.upload(within(dialog).getByLabelText("File to import"), file);

    const input = await within(dialog).findByLabelText("Export passphrase");
    expect(mock.callsTo("POST", "/api/import/csv")).toHaveLength(0);
    await user.type(input, "wrong passphrase");
    await user.click(within(dialog).getByRole("button", { name: "Decrypt and preview" }));
    await waitFor(() => expect(formError()).toBe("Wrong passphrase for this file."));
    expect((input as HTMLInputElement).value).toBe("");

    await user.type(input, passphrase);
    await user.click(within(dialog).getByRole("button", { name: "Decrypt and preview" }));
    expect(await within(dialog).findByText(/entries found · \d+ already in the vault/)).toBeTruthy();
    const preview = mock.callsTo("POST", "/api/import/encrypted").at(-1)!;
    expect(preview.url).toBe("/api/import/encrypted?mode=preview&duplicates=skip");
    expect(text(parseSecretFrame(preview.body, 2)[0]!)).toBe(passphrase);

    await user.click(within(dialog).getByLabelText("Import duplicates too"));
    await user.click(within(dialog).getByRole("button", { name: /^Import \d+ entr/ }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const imported = mock.callsTo("POST", "/api/import/encrypted").at(-1)!;
    expect(imported.url).toBe("/api/import/encrypted?mode=import&duplicates=add");
    expect(text(parseSecretFrame(imported.body, 2)[0]!)).toBe(passphrase);
    expect(toasts().some((t) => t.includes("plain text"))).toBe(false);
  });
});

describe("complete export and JSON import", () => {
  it("offers the complete JSON export as the recommended content and exports it in plain text", async () => {
    const { mock, user, dialog } = await openExport();
    const downloads = captureDownloads();
    expect((within(dialog).getByLabelText(/Complete \(JSON, recommended\)/) as HTMLInputElement).checked).toBe(true);
    expect(dialog.textContent).toMatch(/Attachments are in the encrypted complete export only/);
    await user.click(within(dialog).getByLabelText(/Unencrypted/));
    await user.type(within(dialog).getByLabelText(/Type the vault name/), "vault");
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Export JSON in plain text" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(mock.callsTo("POST", "/api/export/json")).toHaveLength(1);
    expect(downloads.names[0]).toMatch(/^hatchlock-vault-\d{4}-\d{2}-\d{2}\.json$/);
    const exported = JSON.parse(await downloads.blobs[0]!.text()) as { encrypted: boolean; items: unknown[] };
    expect(exported.encrypted).toBe(false);
    expect(exported.items.length).toBeGreaterThan(0);

    // the file comes back through the import dialog, which names the format
    await user.click(screen.getByRole("button", { name: "Import / Export" }));
    await user.click(await screen.findByRole("menuitem", { name: "Import from a file…" }));
    const importDialog = await screen.findByRole("dialog", { name: "Import from a file" });
    await user.upload(within(importDialog).getByLabelText("File to import"), new File([await downloads.blobs[0]!.text()], "x.json"));
    expect(await within(importDialog).findByText("Hatchlock (complete export)")).toBeTruthy();
    expect(mock.callsTo("POST", "/api/import/csv")).toHaveLength(1);
  });

  it("asks for the password of a password-protected Bitwarden export", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    const plain = JSON.stringify({ encrypted: false, folders: [], items: [{ type: 1, name: "From Bitwarden", login: { username: "u", password: "p" } }] });
    // the mock's stand-in for Bitwarden's encryption: its password is the salt (mock/server.ts)
    const file = JSON.stringify(
      { encrypted: true, passwordProtected: true, salt: "bw password", kdfType: 0, kdfIterations: 600000, encKeyValidation_DO_NOT_EDIT: "2.x|y|z", data: btoa(plain) },
      null,
      2,
    );
    await user.click(screen.getByRole("button", { name: "Import / Export" }));
    await user.click(await screen.findByRole("menuitem", { name: "Import from a file…" }));
    const dialog = await screen.findByRole("dialog", { name: "Import from a file" });
    await user.upload(within(dialog).getByLabelText("File to import"), new File([file], "bitwarden_encrypted_export.json"));
    const input = await within(dialog).findByLabelText("Export password");
    expect(dialog.textContent).toMatch(/password-protected Bitwarden export/);
    expect(mock.callsTo("POST", "/api/import/csv")).toHaveLength(0);
    await user.type(input, "wrong");
    await user.click(within(dialog).getByRole("button", { name: "Decrypt and preview" }));
    await waitFor(() => expect(formError()).toBe("Wrong passphrase for this file."));
    await user.type(input, "bw password");
    await user.click(within(dialog).getByRole("button", { name: "Decrypt and preview" }));
    expect(await within(dialog).findByText("Bitwarden JSON")).toBeTruthy();
    expect(within(dialog).getByText("From Bitwarden")).toBeTruthy();
    const preview = mock.callsTo("POST", "/api/import/encrypted").at(-1)!;
    expect(text(parseSecretFrame(preview.body, 2)[0]!)).toBe("bw password");
  });
});

describe("export of selected entries", () => {
  async function startSelection() {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await screen.findByText("github.com");
    expect(screen.queryByRole("checkbox", { name: "Select github.com" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Import / Export" }));
    await user.click(await screen.findByRole("menuitem", { name: "Export selected…" }));
    const bar = await screen.findByRole("region", { name: "Selection for the export" });
    return { mock, user, bar };
  }

  it("selects entries by checkbox and all shown after a search, and exports exactly those, encrypted", async () => {
    const { mock, user, bar } = await startSelection();
    const downloads = captureDownloads();
    await waitFor(() => expect(document.activeElement).toBe(within(bar).getByRole("checkbox", { name: "Select all shown" })));
    expect(within(bar).getByRole("status").textContent).toBe("Tick the entries to export.");
    expect((within(bar).getByRole("button", { name: "Export selected…" }) as HTMLButtonElement).disabled).toBe(true);

    await user.click(screen.getByRole("checkbox", { name: "Select Visa" }));
    expect(within(bar).getByRole("status").textContent).toBe("1 selected");

    // a search: "Select all shown" ticks only what the list shows; the earlier tick stays
    await user.type(screen.getByRole("searchbox"), "netflix");
    await user.click(within(bar).getByRole("checkbox", { name: "Select all shown" }));
    expect((screen.getByRole("checkbox", { name: "Select netflix.com" }) as HTMLInputElement).checked).toBe(true);
    expect(within(bar).getByRole("status").textContent).toBe("2 selected (1 of them not shown by the search or filter)");
    await user.clear(screen.getByRole("searchbox"));
    expect((screen.getByRole("checkbox", { name: "Select Visa" }) as HTMLInputElement).checked).toBe(true);
    expect((screen.getByRole("checkbox", { name: "Select github.com" }) as HTMLInputElement).checked).toBe(false);
    const all = within(bar).getByRole("checkbox", { name: "Select all shown" }) as HTMLInputElement;
    expect(all.checked).toBe(false);
    expect(all.indeterminate).toBe(true);

    await user.click(within(bar).getByRole("button", { name: "Export selected…" }));
    const dialog = await screen.findByRole("dialog", { name: "Export selected entries" });
    expect(within(dialog).queryByRole("radio")).toBeNull(); // always complete and encrypted
    const listed = within(within(dialog).getByRole("list", { name: "Selected entries" })).getAllByRole("listitem").map((li) => li.textContent);
    expect(listed).toHaveLength(2);
    expect(listed.some((l) => l?.startsWith("Visa"))).toBe(true);
    expect(listed.some((l) => l?.slice(0, "netflix".length) === "netflix")).toBe(true); // a title, not a URL check

    await user.click(within(dialog).getByRole("button", { name: "Suggest a passphrase" }));
    const suggested = await waitFor(() => {
      const value = (within(dialog).getByLabelText("Export passphrase") as HTMLInputElement).value;
      expect(value).not.toBe("");
      return value;
    });
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Export 2 entries" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    const call = mock.callsTo("POST", "/api/export/selected")[0]!;
    const fields = parseSecretFrame(call.body, 5).map(text);
    expect(fields.slice(0, 4)).toEqual([KIND_MASTER, "", SAMPLE_MASTER, suggested]);
    const ids = fields[4]!.split(",");
    expect(ids).toHaveLength(2);
    expect(mock.callsTo("POST", "/api/export/json-age")).toHaveLength(0);
    expect(downloads.names[0]).toMatch(/^hatchlock-vault-\d{4}-\d{2}-\d{2}-selection\.json\.age$/);
    expect((await downloads.blobs[0]!.text()).startsWith("age-encryption.org/v1\n")).toBe(true);
    expect(toasts().some((t) => /^2 entries exported to hatchlock-vault-.*-selection\.json\.age/.test(t))).toBe(true);
    // done: the selection mode ends
    expect(screen.queryByRole("region", { name: "Selection for the export" })).toBeNull();
    expect(screen.queryByRole("checkbox", { name: "Select Visa" })).toBeNull();
  });

  it("works by keyboard, names entries with re-prompt, and Done leaves the selection", async () => {
    const { user, bar } = await startSelection();
    await waitFor(() => expect(document.activeElement).toBe(within(bar).getByRole("checkbox", { name: "Select all shown" })));
    await user.keyboard(" ");
    expect(within(bar).getByRole("status").textContent).toMatch(/^\d+ selected$/);
    await user.keyboard(" ");
    expect(within(bar).getByRole("status").textContent).toBe("Tick the entries to export.");
    const jane = screen.getByRole("checkbox", { name: "Select Jane Doe" });
    jane.focus();
    await user.keyboard(" ");
    expect((jane as HTMLInputElement).checked).toBe(true);
    await user.click(within(bar).getByRole("button", { name: "Export selected…" }));
    const dialog = await screen.findByRole("dialog", { name: "Export selected entries" });
    expect(within(dialog).getByText(/1 of them asks you to confirm that it is you before showing secrets/)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(jane.isConnected && (jane as HTMLInputElement).checked).toBe(true); // a cancelled export keeps the selection

    await user.click(within(bar).getByRole("button", { name: "Done" }));
    expect(screen.queryByRole("region", { name: "Selection for the export" })).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("heading", { level: 1 })));
  });

  it("reports an entry that is gone meanwhile", async () => {
    const { mock, user } = await startSelection();
    await user.click(screen.getByRole("checkbox", { name: "Select Visa" }));
    // deleted in another tab or on the command line meanwhile: the server answers as the real one does
    mock.overrides.push((method, url) =>
      method === "POST" && url === "/api/export/selected"
        ? new Response(JSON.stringify({ error: "Entry not found", reason: "ENTRY_NOT_FOUND" }), { status: 404, headers: { "Content-Type": "application/json" } })
        : null,
    );
    await user.click(screen.getByRole("button", { name: "Export selected…" }));
    const dialog = await screen.findByRole("dialog", { name: "Export selected entries" });
    await user.click(within(dialog).getByRole("button", { name: "Suggest a passphrase" }));
    await waitFor(() => expect((within(dialog).getByLabelText("Export passphrase") as HTMLInputElement).value).not.toBe(""));
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Export 1 entry" }));
    await waitFor(() => expect(mock.callsTo("POST", "/api/export/selected")).toHaveLength(1));
    await waitFor(() => expect(formError()).toBe("The entry was not found (it may have been deleted meanwhile)."));
    // the list is loaded again, so that an entry deleted elsewhere drops out of the selection
    await waitFor(() => expect(mock.callsTo("GET", "/api/entries").length).toBeGreaterThan(1));
  });
});
