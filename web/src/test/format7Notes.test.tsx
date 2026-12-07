// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { installMock, renderApp, SAMPLE_MASTER, toasts, waitForVault } from "./harness";

describe("the update to format 7", () => {
  it("names the entries whose notes it moved, and those notes open on request", async () => {
    const mock = installMock({ formatUpdate: { fromFormat: 6, backup: "/home/dev/.hatchlock/backups/vault-format6.db", movedNotes: ["router admin"] } });
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    const notice = screen.getByRole("status", { name: "Vault updated" });
    expect(notice.textContent).toContain("moved into a hidden field; open the entry to see them: router admin.");

    await user.click(await screen.findByRole("button", { name: "Show details for router admin" }));
    await user.click(screen.getByRole("button", { name: "Show notes of router admin" }));
    expect(await screen.findByText(/Factory reset/)).toBeTruthy();
    expect(mock.calls.filter((c) => c.method === "POST" && c.url.endsWith("/notes"))).toHaveLength(1);
  });
});

describe("the export of a vault with entry kinds", () => {
  it("still reports the values it left out because they are damaged", async () => {
    const mock = installMock();
    mock.server.dir.current.damageField("Visa", "CVV");
    vi.spyOn(URL, "createObjectURL").mockImplementation(() => "blob:test");
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Import / Export" }));
    await user.click(await screen.findByRole("menuitem", { name: "Export…" }));
    const dialog = await screen.findByRole("dialog", { name: "Export entries" });
    await user.click(within(dialog).getByLabelText(/Logins and notes \(CSV\)/));
    await user.click(within(dialog).getByLabelText(/Unencrypted/));
    await user.type(within(dialog).getByLabelText(/Type the vault name/), "vault");
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Export CSV in plain text" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(toasts()).toContain("Left out of the export because they are damaged and could not be opened: Visa: CVV.");
  });

  it("opens the re-prompt entries like any re-entry: no second question afterwards", async () => {
    const mock = installMock();
    vi.spyOn(URL, "createObjectURL").mockImplementation(() => "blob:test");
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Import / Export" }));
    await user.click(await screen.findByRole("menuitem", { name: "Export…" }));
    const dialog = await screen.findByRole("dialog", { name: "Export entries" });
    await user.click(within(dialog).getByLabelText(/Logins and notes \(CSV\)/));
    await user.click(within(dialog).getByLabelText(/Unencrypted/));
    await user.type(within(dialog).getByLabelText(/Type the vault name/), "vault");
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Export CSV in plain text" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    await user.click(await screen.findByRole("button", { name: "Show details for Jane Doe" }));
    await user.click(screen.getByRole("button", { name: "Show Passport of Jane Doe" }));
    expect(await screen.findByText("X1234567")).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(mock.callsTo("POST", "/api/reprompt")).toHaveLength(0);
  });
});
