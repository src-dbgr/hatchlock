// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { readOnlyText } from "../components/ReadOnly";
import { formError, installMock, renderApp, toasts, waitForVault } from "./harness";

const READ_ONLY_HINT = "Not available: the vault is read-only.";

const disabled = (el: HTMLElement): boolean => (el as HTMLButtonElement).disabled;

describe("read-only vault", () => {
  it("shows the reason and disables every writing action up front; reading, copying and export stay", async () => {
    const mock = installMock({ readOnly: "NOT_WRITABLE" });
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    const message = readOnlyText(mock.server.dir.current.readOnly!);

    const banner = screen.getByRole("region", { name: "Read-only vault" });
    expect(banner.textContent).toContain(message);

    const newEntry = screen.getByRole("button", { name: /New entry/ });
    expect(disabled(newEntry)).toBe(true);
    expect(newEntry.title).toBe(READ_ONLY_HINT);

    await user.click(screen.getByRole("button", { name: "Import / Export" }));
    expect(disabled(await screen.findByRole("menuitem", { name: "Import from a file…" }))).toBe(true);
    expect(disabled(screen.getByRole("menuitem", { name: "Import token…" }))).toBe(true);
    const exportItem = screen.getByRole("menuitem", { name: "Export…" });
    expect(disabled(exportItem)).toBe(false);
    await user.click(exportItem);
    const exportDialog = await screen.findByRole("dialog", { name: "Export entries" });
    await user.click(within(exportDialog).getByRole("button", { name: "Cancel" }));

    await user.click(await screen.findByRole("button", { name: "Show details for City library" }));
    const entry = document.getElementById(screen.getByRole("button", { name: "Hide details for City library" }).getAttribute("aria-controls")!)!;
    for (const name of [/Edit/, /Change password/, /New password/, /Delete/]) {
      const button = within(entry).getByRole("button", { name });
      expect(disabled(button)).toBe(true);
      expect(button.title).toBe(READ_ONLY_HINT);
    }
    // reading and copying stay
    await user.click(within(entry).getAllByRole("button", { name: "Show" })[0]!);
    expect(await within(entry).findByText("0815")).toBeTruthy();
    const copy = within(entry).getAllByRole("button", { name: /Copy/ })[0]!;
    expect(disabled(copy)).toBe(false);
    await user.click(copy);
    await waitFor(() => expect(toasts()).toContain("Password copied. The clipboard clears in 20 s."));

    await user.click(screen.getByRole("button", { name: /Security/ }));
    const security = await screen.findByRole("dialog", { name: "Security" });
    for (const name of ["Add key file", "Change master passphrase"]) {
      expect(disabled(within(security).getByRole("button", { name }))).toBe(true);
    }
    expect(within(security).getByText("The vault is read-only: its key file and master passphrase cannot be changed.")).toBeTruthy();
    await user.click(within(security).getByRole("button", { name: /Close/ }));

    await user.click(screen.getByRole("button", { name: /Switch vault/ }));
    await user.click(await screen.findByRole("menuitem", { name: /Manage vaults/ }));
    const manage = await screen.findByRole("dialog", { name: "Manage vaults" });
    expect(disabled(await within(manage).findByRole("button", { name: "Rename vault" }))).toBe(true);
    expect(disabled(within(manage).getByRole("button", { name: "Rename work" }))).toBe(false);
    expect(disabled(within(manage).getByRole("button", { name: "Back up vault" }))).toBe(false);

    // nothing writing was sent
    expect(mock.calls.filter((c) => c.method !== "GET" && !c.url.startsWith("/api/entries/") && c.url !== "/api/ping")).toEqual([]);
  });

  it("marks each disabled control with aria-disabled and a description of the reason", async () => {
    const mock = installMock({ readOnly: "NOT_WRITABLE" });
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    const message = readOnlyText(mock.server.dir.current.readOnly!);
    const describedReason = (el: HTMLElement) => {
      expect(el.getAttribute("aria-disabled")).toBe("true");
      expect(disabled(el)).toBe(true);
      const id = el.getAttribute("aria-describedby");
      expect(id).not.toBeNull();
      return document.getElementById(id!)?.textContent ?? "";
    };
    expect(describedReason(screen.getByRole("button", { name: /New entry/ }))).toBe(`${READ_ONLY_HINT} ${message}`);
    await user.click(screen.getByRole("button", { name: "Import / Export" }));
    expect(describedReason(await screen.findByRole("menuitem", { name: "Import token…" }))).toContain(message);
    expect(screen.getByRole("menuitem", { name: "Export…" }).getAttribute("aria-disabled")).toBeNull();
    await user.keyboard("{Escape}");
    await user.click(await screen.findByRole("button", { name: "Show details for Bank" }));
    expect(describedReason(screen.getByRole("button", { name: /Edit/ }))).toContain(message);
    await user.click(screen.getByRole("button", { name: /Security/ }));
    const security = await screen.findByRole("dialog", { name: "Security" });
    expect(describedReason(within(security).getByRole("button", { name: "Change master passphrase" }))).toContain(message);
  });

  it("disables the writing actions of the empty state", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    for (const e of vault.list()) vault.remove(e.id);
    vault.makeReadOnly("NEWER_SLOT");
    renderApp();
    await waitForVault();
    const empty = await screen.findByRole("region", { name: "No entries yet" });
    for (const name of [/New entry/, /Import from a file/, /Import token/]) expect(disabled(within(empty).getByRole("button", { name }))).toBe(true);
  });

  it("shows the reason on the lock screen too", async () => {
    const mock = installMock({ initial: "locked", readOnly: "BACKUP_COPY" });
    renderApp();
    const banner = await screen.findByRole("region", { name: "Read-only vault" });
    expect(banner.textContent).toContain(readOnlyText(mock.server.dir.current.readOnly!));
    expect(screen.getByRole("heading", { name: /Unlock/ })).toBeTruthy();
  });

  it("a save refused with 409 VAULT_READ_ONLY keeps the form, shows the message and offers Copy for each field", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /New entry/ }));
    const dialog = await screen.findByRole("dialog", { name: "New entry" });
    await user.type(within(dialog).getByLabelText(/^Site/), "forum.example");
    await user.type(within(dialog).getByLabelText(/^Username/), "jane");
    await user.click(within(dialog).getByLabelText(/Save an existing password/));
    await user.type(within(dialog).getByLabelText("Existing password"), "my old secret");

    // The vault became read-only while the form was open (e.g. the folder is no longer writable).
    mock.server.dir.current.makeReadOnly("NOT_WRITABLE");
    const message = readOnlyText(mock.server.dir.current.readOnly!);
    await user.click(within(dialog).getByRole("button", { name: "Save entry" }));

    await waitFor(() => expect(formError()).toBe(message));
    expect(screen.getByRole("dialog", { name: "New entry" })).toBe(dialog);
    expect((within(dialog).getByLabelText(/^Site/) as HTMLInputElement).value).toBe("forum.example");
    expect((within(dialog).getByLabelText(/^Username/) as HTMLInputElement).value).toBe("jane");
    expect((within(dialog).getByLabelText("Existing password") as HTMLInputElement).value).toBe("my old secret");
    expect(within(dialog).queryByRole("button", { name: "Copy URL" })).toBeNull(); // empty fields are left out

    await user.click(within(dialog).getByRole("button", { name: "Copy Password" }));
    await waitFor(() => expect(toasts()).toContain("Password copied. The clipboard clears in 20 s."));
    expect(await navigator.clipboard.readText()).toBe("my old secret");
    await user.click(within(dialog).getByRole("button", { name: "Copy Site" }));
    expect(await navigator.clipboard.readText()).toBe("forum.example");
    await user.click(within(dialog).getByRole("button", { name: "Copy Username" }));
    expect(await navigator.clipboard.readText()).toBe("jane");

    // The state was re-read: saving is disabled now, the banner shows the reason.
    await waitFor(() => expect(disabled(within(dialog).getByRole("button", { name: "Save entry" }))).toBe(true));
    expect(screen.getByRole("region", { name: "Read-only vault" }).textContent).toContain(message);
    expect(mock.callsTo("POST", "/api/entries/login")).toHaveLength(1);
  });

  it("an edit refused as read-only keeps the changed fields", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(await screen.findByRole("button", { name: "Show details for Bank" }));
    await user.click(screen.getByRole("button", { name: /Edit/ }));
    const dialog = await screen.findByRole("dialog", { name: "Edit Bank" });
    const notes = within(dialog).getByLabelText(/^Notes/) as HTMLTextAreaElement;
    await user.clear(notes);
    await user.type(notes, "new notes");
    mock.server.dir.current.makeReadOnly("NOT_WRITABLE");
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(formError()).toBe(readOnlyText(mock.server.dir.current.readOnly!)));
    expect(notes.value).toBe("new notes");
    await user.click(within(dialog).getByRole("button", { name: "Copy Notes" }));
    expect(await navigator.clipboard.readText()).toBe("new notes");
  });
});
