// @vitest-environment jsdom
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { installMock, renderApp, waitForVault } from "./harness";

async function openManageVaults() {
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: /Switch vault/ }));
  await user.click(await screen.findByRole("menuitem", { name: /Manage vaults/ }));
  return screen.findByRole("dialog", { name: "Manage vaults" });
}

describe("possible sync conflict copies", () => {
  it("lists other .db files of the folder as a hint, with the vault they may belong to", async () => {
    const mock = installMock({ conflictCopies: ["vault (conflicted copy 2026-12-24).db", "notes.sqlite.db"] });
    renderApp();
    await waitForVault();
    const dialog = await openManageVaults();
    const list = await within(dialog).findByRole("list", { name: "Possible sync conflict copies" });
    const items = within(list).getAllByRole("listitem").map((item) => item.textContent);
    expect(items).toEqual(["vault (conflicted copy 2026-12-24).db – a copy of vault?", "notes.sqlite.db"]);
    expect(dialog.textContent).toContain("hatch vaults restore <file> <new name>");
    expect(dialog.textContent).toContain("Hatchlock does not change them");
    // a hint only: no request touches them
    expect(mock.calls.filter((c) => c.method !== "GET")).toHaveLength(0);
  });

  it("shows nothing when there are none", async () => {
    installMock();
    renderApp();
    await waitForVault();
    const dialog = await openManageVaults();
    await within(dialog).findByRole("list", { name: "Vaults" });
    expect(within(dialog).queryByText("Possible sync conflict copies")).toBeNull();
  });
});
