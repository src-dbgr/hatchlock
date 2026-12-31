// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { axeViolations } from "./axe";
import { installMock, renderApp, toasts, waitForVault } from "./harness";

async function openManageVaults() {
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: /Switch vault/ }));
  await user.click(await screen.findByRole("menuitem", { name: /Manage vaults/ }));
  return screen.findByRole("dialog", { name: "Manage vaults" });
}

describe("possible sync conflict copies", () => {
  it("lists other .db files of the folder, with the vault they may belong to and a merge into the open vault", async () => {
    const mock = installMock({ conflictCopies: ["vault (conflicted copy 2026-12-24).db", "notes.sqlite.db"] });
    renderApp();
    await waitForVault();
    const dialog = await openManageVaults();
    const list = await within(dialog).findByRole("list", { name: "Possible sync conflict copies" });
    const files = within(list)
      .getAllByRole("listitem")
      .map((item) => item.querySelector("span")?.textContent);
    expect(files).toEqual(["vault (conflicted copy 2026-12-24).db – a copy of vault?", "notes.sqlite.db"]);
    expect(within(list).getAllByRole("button", { name: /^Merge .* into vault$/ })).toHaveLength(2);
    expect(dialog.textContent).toContain("hatch vaults merge <file> <vault>");
    expect(dialog.textContent).toContain("Hatchlock does not change them");
    // listing changes nothing
    expect(mock.calls.filter((c) => c.method !== "GET" && c.url !== "/api/ping")).toHaveLength(0);
  });

  it("merges a copy into the open vault, then shows the second version to review, keep or delete", async () => {
    const mock = installMock({ conflictCopies: ["vault (conflicted copy 2026-12-24).db"] });
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    const dialog = await openManageVaults();
    await user.click(within(dialog).getByRole("button", { name: "Merge vault (conflicted copy 2026-12-24).db into vault" }));
    const merged = await screen.findByRole("dialog", { name: "Copy merged" });
    expect(merged.textContent).toContain("was merged into vault");
    expect(merged.textContent).toContain("1 entry was changed in both. No change was lost");
    expect(merged.textContent).toContain("The file itself was not changed");
    expect(mock.callsTo("POST", "/api/vault/merge")).toHaveLength(1);
    expect(await axeViolations()).toEqual([]);
    await user.click(within(merged).getByRole("button", { name: "Done" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Manage vaults" })).getByRole("button", { name: "Close" }));

    // the list: a banner, a filter, the second version marked
    const banner = await screen.findByText(/1 entry was changed in two places at the same time/);
    await user.click(within(banner.closest(".conflict-banner") as HTMLElement).getByRole("button", { name: "Review" }));
    expect(screen.getByRole("button", { name: "Conflicts, 1" }).getAttribute("aria-pressed")).toBe("true");
    const entries = screen.getAllByRole("listitem").filter((li) => li.classList.contains("entry"));
    expect(entries).toHaveLength(1);
    const site = entries[0]!.querySelector(".entry-site")!.textContent!;
    expect(entries[0]!.textContent).toContain("Second version");
    await user.click(within(entries[0]!).getByRole("button", { name: `Show details for ${site}` }));
    expect(entries[0]!.textContent).toContain(`The other version is ${site}.`);
    expect(await axeViolations()).toEqual([]);

    // delete asks first; then the copy is gone, and the filter with it
    await user.click(within(entries[0]!).getByRole("button", { name: `Delete this version of ${site}` }));
    const confirm = await screen.findByRole("dialog", { name: `Delete this version of ${site}?` });
    await user.click(within(confirm).getByRole("button", { name: "Delete this version" }));
    await waitFor(() => expect(toasts().join()).toContain(`This version of ${site} was deleted.`));
    expect(screen.queryByRole("button", { name: /^Conflicts/ })).toBeNull();
    expect(mock.calls.filter((c) => c.url.endsWith("/delete-version"))).toHaveLength(1);

    // a second merge of the same copy changes nothing
    const again = await openManageVaults();
    await user.click(within(again).getByRole("button", { name: "Merge vault (conflicted copy 2026-12-24).db into vault" }));
    expect((await screen.findByRole("dialog", { name: "Copy merged" })).textContent).toContain("Nothing was changed");
  });

  it("keeps the second version: the entry becomes it", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    vault.seedConflictCopy("github.com", "the other computer's notes");
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(await screen.findByRole("button", { name: "Conflicts, 1" }));
    const entry = screen.getAllByRole("listitem").find((li) => li.classList.contains("entry"))!;
    await user.click(within(entry).getByRole("button", { name: "Show details for github.com" }));
    await user.click(within(entry).getByRole("button", { name: "Keep this version of github.com" }));
    await waitFor(() => expect(toasts().join()).toContain("This version of github.com was kept."));
    await waitFor(() => expect(screen.queryByRole("button", { name: /^Conflicts/ })).toBeNull());
    expect(vault.list().find((e) => e.site === "github.com")?.notes).toBe("the other computer's notes");
  });

  /** Opens the second version of github.com and its delete dialog; returns the card and the dialog's text. */
  async function openDelete(user: ReturnType<typeof userEvent.setup>) {
    await user.click(await screen.findByRole("button", { name: "Conflicts, 1" }));
    const card = screen.getAllByRole("listitem").find((li) => li.classList.contains("entry"))!;
    await user.click(within(card).getByRole("button", { name: "Show details for github.com" }));
    await user.click(within(card).getByRole("button", { name: "Delete this version of github.com" }));
    const dialog = await screen.findByRole("dialog", { name: "Delete this version of github.com?" });
    return { card, text: dialog.textContent! };
  }

  it("says that the other version stays only if it does", async () => {
    const mock = installMock();
    mock.server.dir.current.seedConflictCopy("github.com", "there");
    renderApp();
    await waitForVault();
    const { card, text } = await openDelete(userEvent.setup());
    expect(card.textContent).toContain("The other version is github.com.");
    expect(text).toContain("The other version stays.");
  });

  it("says that nothing is left of an entry deleted on the other computer", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const main = vault.list().find((e) => e.site === "github.com")!.id;
    vault.seedConflictCopy("github.com", "changed here", "purge");
    vault.remove(main);
    renderApp();
    await waitForVault();
    const { card, text } = await openDelete(userEvent.setup());
    expect(card.textContent).toContain("deleted on one computer while it was changed on another");
    expect(text).toContain("There is no other version");
    expect(text).not.toContain("stays");
    expect(await axeViolations()).toEqual([]);
  });

  it("says that the other version is in the trash", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const main = vault.list().find((e) => e.site === "github.com")!.id;
    vault.seedConflictCopy("github.com", "there");
    vault.moveToTrash(main);
    renderApp();
    await waitForVault();
    const { card, text } = await openDelete(userEvent.setup());
    expect(card.textContent).toContain("The other version is in the trash.");
    expect(text).toContain("The other version is in the trash");
    expect(text).not.toContain("stays");
  });

  it("asks anew where the other version is before it says what a deletion leaves", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const main = vault.list().find((e) => e.site === "github.com")!.id;
    vault.seedConflictCopy("github.com", "there");
    renderApp();
    await waitForVault();
    vault.remove(main); // after the list was read
    const { text } = await openDelete(userEvent.setup());
    expect(text).toContain("There is no other version");
  });

  it("shows when each version was changed, and where the attachments are", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    vault.seedConflictCopy("github.com", "there");
    const main = vault.list().find((e) => e.site === "github.com" && e.details?.conflict == null)!;
    vault.attach(main.id, "scan.pdf", new Uint8Array([1, 2, 3]));
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(await screen.findByRole("button", { name: "Conflicts, 1" }));
    const card = screen.getAllByRole("listitem").find((li) => li.classList.contains("entry"))!;
    await user.click(within(card).getByRole("button", { name: "Show details for github.com" }));
    expect(card.textContent).toMatch(/This version was changed on .*\d{4}.*\d:\d{2}.*, the other one on .*\d{4}/);
    expect(card.textContent).toContain("Attachments that both versions had are with the other version.");
  });

  it("offers to move the merged file to the trash folder", async () => {
    const mock = installMock({ conflictCopies: ["vault 2.db"] });
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    const dialog = await openManageVaults();
    await user.click(within(dialog).getByRole("button", { name: "Merge vault 2.db into vault" }));
    const merged = await screen.findByRole("dialog", { name: "Copy merged" });
    expect(mock.callsTo("POST", "/api/vault/merge/trash")).toHaveLength(0);
    await user.click(within(merged).getByRole("button", { name: "Move the file to the trash folder" }));
    await waitFor(() => expect(merged.textContent).toContain(".trash/vault 2.db"));
    expect(within(merged).queryByRole("button", { name: "Move the file to the trash folder" })).toBeNull();
    expect(mock.callsTo("POST", "/api/vault/merge/trash")).toHaveLength(1);
    expect(await axeViolations()).toEqual([]);
    await user.click(within(merged).getByRole("button", { name: "Done" }));
    await screen.findByRole("dialog", { name: "Manage vaults" });
    await waitFor(() => expect(screen.queryByRole("list", { name: "Possible sync conflict copies" })).toBeNull());
  });

  it("leaves a file that was replaced since the merge, and says to merge it again", async () => {
    const mock = installMock({ conflictCopies: ["vault 2.db"] });
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    const dialog = await openManageVaults();
    await user.click(within(dialog).getByRole("button", { name: "Merge vault 2.db into vault" }));
    const merged = await screen.findByRole("dialog", { name: "Copy merged" });
    mock.server.dir.current.replaceCopy("vault 2.db");
    await user.click(within(merged).getByRole("button", { name: "Move the file to the trash folder" }));
    await waitFor(() => expect(document.body.textContent).toContain("has changed since it was merged"));
    expect(merged.textContent).not.toContain(".trash/");
    await user.click(within(merged).getByRole("button", { name: "Done" }));
    const list = await screen.findByRole("dialog", { name: "Manage vaults" });
    await user.click(within(list).getByRole("button", { name: "Merge vault 2.db into vault" }));
    const again = await screen.findByRole("dialog", { name: "Copy merged" });
    await user.click(within(again).getByRole("button", { name: "Move the file to the trash folder" }));
    await waitFor(() => expect(again.textContent).toContain(".trash/vault 2.db"));
  });

  it("shows the lock screen if the vault locked meanwhile", async () => {
    const mock = installMock({ conflictCopies: ["vault (conflicted copy 2026-12-24).db"] });
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    const dialog = await openManageVaults();
    const merge = await within(dialog).findByRole("button", { name: /^Merge .* into vault$/ });
    mock.server.dir.current.lock();
    await user.click(merge);
    await screen.findByLabelText("Master passphrase");
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("offers no merge while the vault is locked", async () => {
    installMock({ conflictCopies: ["vault 2.db"], initial: "locked" });
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    const dialog = await openManageVaults();
    await within(dialog).findByRole("list", { name: "Possible sync conflict copies" });
    expect(within(dialog).queryByRole("button", { name: /^Merge/ })).toBeNull();
    expect(dialog.textContent).toContain("Unlock vault to merge a copy into it.");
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
