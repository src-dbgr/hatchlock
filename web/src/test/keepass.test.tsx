// @vitest-environment jsdom
// The import of a KeePass database: password and key file, the job with its progress, cancel, and the import.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { mockKeePassFile } from "../../mock/server.ts";
import { parseSecretFrame } from "../lib/secretFrame";
import { formError, installMock, renderApp, text, toasts, waitForVault } from "./harness";

const CSV = "name,url,username,password\nKeePass mail,https://keepass-mail.example,kp,kp-secret\n";

/** The requests to the job endpoints (GET for the progress, POST to cancel). */
function jobCalls(mock: ReturnType<typeof installMock>, method: string) {
  return mock.calls.filter((c) => c.method === method && c.url.startsWith("/api/import/jobs/"));
}

async function openImport() {
  const mock = installMock();
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await user.click(screen.getByRole("button", { name: "Import / Export" }));
  await user.click(await screen.findByRole("menuitem", { name: "Import from a file…" }));
  const dialog = await screen.findByRole("dialog", { name: "Import from a file" });
  return { mock, user, dialog };
}

describe("import of a KeePass database", () => {
  it("asks for the password and key file, shows the job's progress, previews and imports", async () => {
    const { mock, user, dialog } = await openImport();
    expect(within(dialog).getByText("KeePass, KeePassXC")).toBeTruthy();
    const file = new File([mockKeePassFile(CSV, "kp pw", "key file content")], "Passwords.kdbx");
    await user.upload(within(dialog).getByLabelText("File to import"), file);

    const password = await within(dialog).findByLabelText("Password of the database");
    expect(within(dialog).getByText(/is a KeePass database/)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Open and preview" }));
    expect(formError()).toBe("Enter the password of the database, choose its key file, or both.");
    expect(mock.callsTo("POST", "/api/import/keepass")).toHaveLength(0);

    await user.type(password, "kp pw");
    await user.click(within(dialog).getByRole("button", { name: "Open and preview" }));
    await waitFor(() => expect(formError()).toMatch(/does not open this KeePass database/));

    await user.upload(within(dialog).getByLabelText("Key file (only if the database has one)"),
      new File(["key file content"], "Passwords.keyx"));
    await user.type(password, "kp pw");
    await user.click(within(dialog).getByRole("button", { name: "Open and preview" }));
    expect(await within(dialog).findByText("KeePass (KDBX 4)")).toBeTruthy();
    expect(within(dialog).getByText("KeePass mail")).toBeTruthy();
    const preview = mock.callsTo("POST", "/api/import/keepass").at(-1)!;
    expect(preview.url).toBe("/api/import/keepass?mode=preview&duplicates=skip");
    const fields = parseSecretFrame(preview.body, 3);
    expect(text(fields[0]!)).toBe("kp pw");
    expect(text(fields[1]!)).toBe("key file content");
    expect(jobCalls(mock, "GET").length).toBeGreaterThan(0);

    await user.click(within(dialog).getByRole("button", { name: /^Import 1 entry/ }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const imported = mock.callsTo("POST", "/api/import/keepass").at(-1)!;
    expect(imported.url).toBe("/api/import/keepass?mode=import&duplicates=skip");
    expect(text(parseSecretFrame(imported.body, 3)[0]!)).toBe("kp pw");
    expect(toasts().some((t) => t.includes("plain text"))).toBe(false);
    expect(await screen.findByText("KeePass mail")).toBeTruthy();
  });

  it("cancels the job while the key is derived", async () => {
    const { mock, user, dialog } = await openImport();
    await user.upload(within(dialog).getByLabelText("File to import"), new File([mockKeePassFile(CSV, "kp pw")], "db.kdbx"));
    await user.type(await within(dialog).findByLabelText("Password of the database"), "kp pw");
    await user.click(within(dialog).getByRole("button", { name: "Open and preview" }));
    const progress = await within(dialog).findByRole("progressbar", { name: "Progress of opening the database" });
    expect(progress).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(jobCalls(mock, "POST").length).toBe(1));
    expect(jobCalls(mock, "POST")[0]!.url).toMatch(/\/cancel$/);
    expect(await within(dialog).findByRole("button", { name: "Open and preview" })).toBeTruthy();
    expect(toasts().some((t) => t.includes("Nothing was imported"))).toBe(true);
  });

  it("says the import may have run when its outcome cannot be fetched", async () => {
    const { mock, user, dialog } = await openImport();
    await user.upload(within(dialog).getByLabelText("File to import"), new File([mockKeePassFile(CSV, "kp pw")], "db.kdbx"));
    await user.type(await within(dialog).findByLabelText("Password of the database"), "kp pw");
    await user.click(within(dialog).getByRole("button", { name: "Open and preview" }));
    await within(dialog).findByText("KeePass (KDBX 4)");
    mock.overrides.push((method, url) =>
      method === "GET" && url.startsWith("/api/import/jobs/")
        ? new Response(JSON.stringify({ error: "Internal error", reason: "INTERNAL_ERROR" }), { status: 500 })
        : null,
    );
    await user.click(within(dialog).getByRole("button", { name: /^Import 1 entry/ }));
    await waitFor(() => expect(toasts().some((t) => t.includes("may have completed"))).toBe(true));
  });
});
