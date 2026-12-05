// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { parseSecretFrame } from "../lib/secretFrame";
import { formError, installMock, renderApp, SAMPLE_MASTER, text, toasts, waitForVault } from "./harness";

async function openExport() {
  const mock = installMock();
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
    expect(mock.callsTo("POST", "/api/export/age")).toHaveLength(0);

    await user.click(within(dialog).getByRole("button", { name: "Suggest a passphrase" }));
    const suggested = await waitFor(() => {
      const value = (within(dialog).getByLabelText("Export passphrase") as HTMLInputElement).value;
      expect(value).toMatch(/^[a-z]+(-[a-z]+){5,}$/);
      return value;
    });
    await user.click(within(dialog).getByRole("button", { name: "Export encrypted file" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    const call = mock.callsTo("POST", "/api/export/age")[0]!;
    expect(parseSecretFrame(call.body, 2).map(text)).toEqual([SAMPLE_MASTER, suggested]);
    expect(downloads.names).toHaveLength(1);
    expect(downloads.names[0]).toMatch(/^hatchlock-vault-\d{4}-\d{2}-\d{2}\.csv\.age$/);
    const file = await downloads.blobs[0]!.text();
    expect(file.startsWith("age-encryption.org/v1\n-> scrypt ")).toBe(true);
    expect(toasts().some((t) => /^Exported \d+ entries to hatchlock-vault-.*\.csv\.age/.test(t))).toBe(true);
  });

  it("rates the export passphrase for a stolen export file and accepts Fair with a warning", async () => {
    const { mock, user, dialog } = await openExport();
    captureDownloads();
    await user.type(within(dialog).getByLabelText("Export passphrase"), "summer2024!!");
    await user.type(within(dialog).getByLabelText("Repeat export passphrase"), "summer2024!!");
    expect(await within(dialog).findByText("Strength: Fair")).toBeTruthy();
    expect(
      within(dialog).getByText(/Fair is accepted, but an attacker with many computers and a copy of your export file/),
    ).toBeTruthy();
    expect(
      within(dialog).getByText(
        "If someone stole your export file, guessing this passphrase would take about 2 years on one computer, " +
          "or about 1 hour with 10 000 computers.",
      ),
    ).toBeTruthy();
    expect(within(dialog).getByText(/^Assumes every guess costs one scrypt run with 1 GiB of memory/)).toBeTruthy();
    expect(within(dialog).queryByText(/vault file/)).toBeNull();
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Export encrypted file" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(parseSecretFrame(mock.callsTo("POST", "/api/export/age")[0]!.body, 2).map(text)).toEqual([SAMPLE_MASTER, "summer2024!!"]);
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
    expect(mock.callsTo("POST", "/api/export/age")).toHaveLength(1);
    expect((within(dialog).getByLabelText("Master passphrase") as HTMLInputElement).value).toBe("");
    expect(screen.getByRole("dialog", { name: "Export entries" })).toBeTruthy();
  });

  it("exports plain CSV only after the vault name is typed", async () => {
    const { mock, user, dialog } = await openExport();
    const downloads = captureDownloads();
    await user.click(within(dialog).getByLabelText(/Unencrypted CSV/));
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
    expect(parseSecretFrame(mock.callsTo("POST", "/api/export/csv")[0]!.body, 1).map(text)).toEqual([SAMPLE_MASTER]);
    expect(downloads.names[0]).toMatch(/^hatchlock-vault-\d{4}-\d{2}-\d{2}\.csv$/);
    expect((await downloads.blobs[0]!.text()).startsWith("folder,favorite,type,name,notes,fields,")).toBe(true);
    expect(toasts().some((t) => t.includes("delete it"))).toBe(true);
  });
});

describe("import of an encrypted export", () => {
  it("asks for the passphrase, previews and imports through /api/import/age", async () => {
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
    await user.click(await screen.findByRole("menuitem", { name: "Import from CSV…" }));
    const dialog = await screen.findByRole("dialog", { name: "Import from CSV" });
    await user.upload(within(dialog).getByLabelText("CSV file"), file);

    const input = await within(dialog).findByLabelText("Export passphrase");
    expect(mock.callsTo("POST", "/api/import/csv")).toHaveLength(0);
    await user.type(input, "wrong passphrase");
    await user.click(within(dialog).getByRole("button", { name: "Decrypt and preview" }));
    await waitFor(() => expect(formError()).toBe("Wrong passphrase for this file."));
    expect((input as HTMLInputElement).value).toBe("");

    await user.type(input, passphrase);
    await user.click(within(dialog).getByRole("button", { name: "Decrypt and preview" }));
    expect(await within(dialog).findByText(/entries found · \d+ already in the vault/)).toBeTruthy();
    const preview = mock.callsTo("POST", "/api/import/age").at(-1)!;
    expect(preview.url).toBe("/api/import/age?mode=preview&duplicates=skip");
    expect(text(parseSecretFrame(preview.body, 2)[0]!)).toBe(passphrase);

    await user.click(within(dialog).getByLabelText("Import duplicates too"));
    await user.click(within(dialog).getByRole("button", { name: /^Import \d+ entr/ }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const imported = mock.callsTo("POST", "/api/import/age").at(-1)!;
    expect(imported.url).toBe("/api/import/age?mode=import&duplicates=add");
    expect(text(parseSecretFrame(imported.body, 2)[0]!)).toBe(passphrase);
    expect(toasts().some((t) => t.includes("plain text"))).toBe(false);
  });
});
