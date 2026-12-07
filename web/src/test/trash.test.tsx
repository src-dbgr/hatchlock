// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { installMock, renderApp, toasts, waitForVault } from "./harness";

async function deleteEntry(title: string) {
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await user.click(await screen.findByRole("button", { name: `Show details for ${title}` }));
  const details = document.getElementById(screen.getByRole("button", { name: `Hide details for ${title}` }).getAttribute("aria-controls")!)!;
  await user.click(within(details).getByRole("button", { name: /Delete/ }));
  return user;
}

describe("trash", () => {
  it("Delete moves an entry to the trash at once; Undo in the toast restores it", async () => {
    const mock = installMock();
    const user = await deleteEntry("Visa");
    await waitFor(() => expect(screen.queryByText("Visa", { selector: ".entry-site" })).toBeNull());
    expect(screen.queryByRole("dialog")).toBeNull(); // no confirmation: it can be undone
    const id = mock.server.dir.current.idOf("Visa");
    expect(mock.callsTo("POST", `/api/entries/${id}/trash`)).toHaveLength(1);
    expect(mock.callsTo("DELETE", `/api/entries/${id}`)).toHaveLength(0);
    expect(toasts().join()).toContain("Visa moved to the trash.");
    expect(document.activeElement).toBe(screen.getByRole("heading", { name: /Passwords/ }));

    await user.click(screen.getByRole("button", { name: "Undo" }));
    expect(await screen.findByText("Visa", { selector: ".entry-site" })).toBeTruthy();
    expect(mock.callsTo("POST", `/api/entries/${id}/restore`)).toHaveLength(1);
    await waitFor(() => expect(toasts()).toContain("Visa restored."));
  });

  it("lists the trash with its 30 days; restores and deletes for good after a confirmation", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await screen.findByText("Visa");
    await user.click(screen.getByRole("button", { name: /Trash/ }));
    const heading = await screen.findByRole("heading", { name: /Trash/ });
    expect(document.activeElement).toBe(heading);
    expect(screen.getByText(/stay here for 30 days/)).toBeTruthy();
    expect(await screen.findByText("Old forum recovery codes")).toBeTruthy();
    expect(screen.getByText(/^Deleted /, { selector: ".entry-date" })).toBeTruthy();

    // restore: back in the list
    await user.click(screen.getByRole("button", { name: "Restore Old forum recovery codes" }));
    await waitFor(() => expect(screen.getByText("The trash is empty.")).toBeTruthy());
    await user.click(screen.getByRole("button", { name: "Back to entries" }));
    expect(await screen.findByText("Old forum recovery codes", { selector: ".entry-site" })).toBeTruthy();
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("button", { name: /Trash/ })));

    // delete for good: asks first
    const id = mock.server.dir.current.idOf("Old forum recovery codes");
    mock.server.dir.current.moveToTrash(id);
    await user.click(screen.getByRole("button", { name: /Trash/ }));
    await user.click(await screen.findByRole("button", { name: "Delete Old forum recovery codes for good" }));
    const dialog = await screen.findByRole("dialog", { name: "Delete Old forum recovery codes for good?" });
    expect(within(dialog).getByText(/This cannot be undone/)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Delete for good" }));
    await waitFor(() => expect(screen.getByText("The trash is empty.")).toBeTruthy());
    expect(mock.callsTo("DELETE", `/api/entries/${id}`)).toHaveLength(1);
    expect(toasts()).toContain("Old forum recovery codes deleted for good.");
  });

  it("is read-only in a read-only vault", async () => {
    installMock({ readOnly: "NOT_WRITABLE" });
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(await screen.findByRole("button", { name: /Trash/ }));
    await screen.findByText("Old forum recovery codes");
    expect((screen.getByRole("button", { name: "Restore Old forum recovery codes" }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: "Delete Old forum recovery codes for good" }) as HTMLButtonElement).disabled).toBe(true);
  });
});
