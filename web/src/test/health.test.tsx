// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { installMock, renderApp, waitForVault } from "./harness";

describe("password health", () => {
  it("lists weak and reused passwords and shows an entry from the report", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await screen.findByText("Visa");
    const vault = mock.server.dir.current;
    vault.createStored({ site: "Forum", url: "", username: "", notes: "" }, "Same-Long-Passphrase-42");
    vault.createStored({ site: "Shop", url: "", username: "", notes: "" }, "Same-Long-Passphrase-42");

    await user.click(screen.getByRole("button", { name: /Check passwords/ }));
    const dialog = await screen.findByRole("dialog", { name: "Password health" });
    await within(dialog).findByText(/^Checked \d+ passwords\./);
    expect(mock.callsTo("GET", "/api/health")).toHaveLength(1);
    const weak = within(dialog).getByRole("region", { name: /^Weak/ });
    expect(within(weak).getByText("City library")).toBeTruthy();
    const group = within(dialog).getByRole("list", { name: "Shared by 2 entries" });
    expect(within(group).getAllByRole("button").map((b) => b.getAttribute("aria-label"))).toEqual(["Show Forum", "Show Shop"]);
    expect(dialog.textContent).not.toContain("Same-Long-Passphrase-42");

    await user.type(screen.getByLabelText("Search entries"), "zzz");
    await user.click(within(group).getByRole("button", { name: "Show Shop" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect((screen.getByLabelText("Search entries") as HTMLInputElement).value).toBe("");
    expect(await screen.findByRole("button", { name: "Hide details for Shop" })).toBeTruthy();
  });
});
