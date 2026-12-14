// @vitest-environment jsdom
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent, { type UserEvent } from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import { setLanguage } from "../i18n";
import { axeViolations } from "./axe";
import { escape, installMock, renderApp, waitForVault } from "./harness";
import { mockDevice } from "../../mock/vault.ts";

/**
 * Accessibility checks (docs/accessibility.md): axe-core over every screen and dialog, and the keyboard
 * paths axe cannot see (focus trap, focus return, menus, shortcuts). Colour contrast of both themes is
 * checked from the design tokens in contrast.test.ts: jsdom loads no style sheets.
 */

const expectNoViolations = async (what: string) => expect({ what, violations: await axeViolations() }).toEqual({ what, violations: [] });

async function openVault() {
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await screen.findByText("github.com");
  return user;
}

/** Opens a dialog with `open`, checks the page with it, and closes it with its close button. */
async function checkDialog(user: UserEvent, name: string | RegExp, open: () => Promise<void>) {
  await open();
  const dialog = await screen.findByRole("dialog", { name });
  await expectNoViolations(String(name));
  await user.click(within(dialog).getByRole("button", { name: "Close dialog" }));
  await waitFor(() => expect(screen.queryByRole("dialog", { name })).toBeNull());
}

describe("axe: screens", () => {
  it("unlock and recovery", async () => {
    installMock({ keyFile: "required" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    await expectNoViolations("unlock");

    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitFor(() => expect(document.querySelector(".form-error")).not.toBeNull());
    await expectNoViolations("unlock with an error");

    await user.click(screen.getByRole("button", { name: "Forgot your master passphrase?" }));
    await screen.findByRole("heading", { name: "Forgot your master passphrase?" });
    await expectNoViolations("recovery");
  });

  it("create a vault", async () => {
    installMock({ initial: "uninitialized" });
    renderApp();
    await screen.findByRole("heading", { level: 1 });
    await expectNoViolations("create vault");
  });

  it("vault list, every kind of entry opened, trash", async () => {
    installMock();
    const user = await openVault();
    await expectNoViolations("vault list");

    for (const title of ["github.com", "Visa", "Jane Doe", "Wi-Fi guest network", "Gym locker"]) {
      await user.click(screen.getByRole("button", { name: `Show details for ${title}` }));
      await screen.findByRole("button", { name: `Hide details for ${title}` });
      await expectNoViolations(`entry ${title}`);
      await user.click(screen.getByRole("button", { name: `Hide details for ${title}` }));
    }

    await user.click(screen.getByRole("button", { name: /Trash/ }));
    await screen.findByRole("heading", { name: /^Trash/ });
    await expectNoViolations("trash");
  });

  it("in German too (lang of the page follows)", async () => {
    installMock();
    await act(() => setLanguage("de"));
    renderApp();
    await screen.findByRole("heading", { name: /Passwörter/ });
    expect(document.documentElement.lang).toBe("de");
    await expectNoViolations("vault list, German");
  });
});

describe("axe: dialogs", () => {
  it("security: devices and the removal of one", async () => {
    const mock = installMock();
    mock.server.dir.current.deviceSlots = [
      mockDevice("01010101010101010101010101010101", { label: "Work Mac", platform: "macOS", protection: "passcode", model: "Mac" }),
      mockDevice("02020202020202020202020202020202", { label: "", protection: null, protectionUnknown: true, model: null, modelUnknown: true, created: null }),
    ];
    const user = await openVault();
    await user.click(screen.getByRole("button", { name: /Security/ }));
    const security = await screen.findByRole("dialog", { name: "Security" });
    await within(security).findByText("Work Mac");
    await expectNoViolations("security: devices");
    await user.click(within(security).getByRole("button", { name: "Remove Work Mac" }));
    const dialog = await screen.findByRole("dialog", { name: "Remove device?" });
    expect(document.activeElement).toBe(within(dialog).getByRole("button", { name: "Cancel" }));
    await user.click(within(dialog).getByRole("button", { name: "Remove device" }));
    await waitFor(() => expect(document.querySelector(".form-error")).not.toBeNull());
    await expectNoViolations("security: remove a device, with an error");
  });

  it("re-key steps and the rotation list", async () => {
    const mock = installMock();
    mock.server.dir.current.otherSlots = { passkeys: 1, devices: 0 };
    const user = await openVault();
    await user.click(screen.getByRole("button", { name: /Security/ }));
    const security = await screen.findByRole("dialog", { name: "Security" });
    await user.click(within(security).getByRole("button", { name: "Something leaked…" }));
    const dialog = await screen.findByRole("dialog", { name: "Something leaked?" });
    await expectNoViolations("re-key: what became known");
    await user.click(within(dialog).getByRole("radio", { name: /Only my master passphrase/ }));
    await expectNoViolations("re-key: only a secret");
    await user.click(within(dialog).getByRole("radio", { name: /A copy of the vault file may be elsewhere/ }));
    await user.click(within(dialog).getByRole("button", { name: "Continue" }));
    await within(dialog).findByLabelText("Current master passphrase");
    await expectNoViolations("re-key: form");
    await user.click(within(dialog).getByRole("button", { name: "Continue to the new recovery code" }));
    await waitFor(() => expect(document.querySelector(".form-error")).not.toBeNull());
    await expectNoViolations("re-key: form with an error");
    await user.type(within(dialog).getByLabelText("Current master passphrase"), "correct horse battery staple");
    await user.type(within(dialog).getByLabelText("New master passphrase"), "a much better passphrase");
    await user.type(within(dialog).getByLabelText("Repeat new master passphrase"), "a much better passphrase");
    await user.click(within(dialog).getByRole("checkbox", { name: "Remove these passkeys and devices" }));
    await user.click(within(dialog).getByRole("button", { name: "Continue to the new recovery code" }));
    await within(dialog).findByRole("button", { name: "I have written it down" });
    await expectNoViolations("re-key: recovery code");
    const groups = [...document.querySelectorAll(".recovery-sheet .recovery-group")].map((g) => g.textContent ?? "");
    await user.click(within(dialog).getByRole("button", { name: "I have written it down" }));
    const inputs = await within(dialog).findAllByLabelText(/^Group \d+$/);
    for (const input of inputs) {
      const number = Number(/\d+/.exec(document.querySelector(`label[for="${input.id}"]`)?.textContent ?? "")![0]);
      await user.type(input, groups[number - 1]!);
    }
    await expectNoViolations("re-key: confirm the code");
    await user.click(within(dialog).getByRole("button", { name: "Re-key now" }));
    const done = await screen.findByRole("dialog", { name: "Vault re-keyed" });
    await expectNoViolations("re-key: done");
    await user.click(within(done).getByRole("button", { name: "Open the rotation list" }));
    const rotation = await screen.findByRole("dialog", { name: "Rotation list" });
    await within(rotation).findByRole("list", { name: "Open entries" });
    await expectNoViolations("rotation list");
    await user.click(within(rotation).getAllByRole("button", { name: /is no longer used$/ })[0]!);
    await expectNoViolations("rotation list: delete confirmation");
    await user.click(within(rotation).getByRole("button", { name: "Close dialog" }));
    await screen.findByRole("region", { name: "Rotation list" });
    await expectNoViolations("vault with the rotation banner");
  }, 20_000); // runs axe over every re-key step; slow on loaded CI runners

  it("top bar, list and import / export dialogs", async () => {
    installMock();
    const user = await openVault();
    const top = (name: RegExp) => async () => user.click(screen.getByRole("button", { name }));
    await checkDialog(user, "Security", top(/Security/));
    await checkDialog(user, "Browsers", top(/Browsers/));
    await checkDialog(user, "Password health", top(/Check passwords/));
    await checkDialog(user, "Quit the app?", top(/Quit/));
    const menu = (item: string) => async () => {
      await user.click(screen.getByRole("button", { name: "Import / Export" }));
      await expectNoViolations("import / export menu");
      await user.click(await screen.findByRole("menuitem", { name: item }));
    };
    await checkDialog(user, "Import from a file", menu("Import from a file…"));
    await checkDialog(user, "Import token", menu("Import token…"));
    await checkDialog(user, "Export entries", menu("Export…"));
    await checkDialog(user, "Manage vaults", async () => {
      await user.click(screen.getByRole("button", { name: /Switch vault/ }));
      await user.click(await screen.findByRole("menuitem", { name: /Manage vaults/ }));
    });
  }, 20_000); // runs axe over many dialogs; slow on loaded CI runners

  it("selection mode of the list and the export of selected entries, in English and German", async () => {
    installMock();
    const user = await openVault();
    await user.click(screen.getByRole("button", { name: "Import / Export" }));
    await user.click(await screen.findByRole("menuitem", { name: "Export selected…" }));
    const bar = await screen.findByRole("region", { name: "Selection for the export" });
    await expectNoViolations("selection mode, nothing selected");
    await user.click(screen.getByRole("checkbox", { name: "Select Jane Doe" }));
    await user.click(screen.getByRole("checkbox", { name: "Select github.com" }));
    await expectNoViolations("selection mode, two selected");
    await checkDialog(user, "Export selected entries", async () => user.click(within(bar).getByRole("button", { name: "Export selected…" })));
    await act(() => setLanguage("de"));
    await screen.findByRole("region", { name: "Auswahl für den Export" });
    await expectNoViolations("selection mode, German");
    await user.click(screen.getByRole("button", { name: "Ausgewählte exportieren…" }));
    await screen.findByRole("dialog", { name: "Ausgewählte Einträge exportieren" });
    await expectNoViolations("export of selected entries, German");
    await act(() => setLanguage("en"));
  });

  it("new entry of every kind", async () => {
    installMock();
    const user = await openVault();
    await user.click(screen.getAllByRole("button", { name: /New entry/ })[0]!);
    const dialog = await screen.findByRole("dialog", { name: "New entry" });
    const kinds = [...(within(dialog).getByLabelText("Kind") as HTMLSelectElement).options].map((o) => o.value);
    expect(kinds.length).toBeGreaterThan(3);
    for (const kind of kinds) {
      await user.selectOptions(within(dialog).getByLabelText("Kind"), kind);
      await expectNoViolations(`new ${kind}`);
    }
  });

  it("edit, fields and password dialogs of entries", async () => {
    installMock();
    const user = await openVault();
    for (const title of ["github.com", "City library", "Visa"]) {
      await user.click(screen.getByRole("button", { name: `Show details for ${title}` }));
      const card = document.getElementById(screen.getByRole("button", { name: `Hide details for ${title}` }).getAttribute("aria-controls")!)!;
      const actions = within(card.querySelector<HTMLElement>(".entry-footer-actions")!)
        .getAllByRole("button")
        .filter((b) => !/Trash|Delete/.test(b.textContent ?? "") && b.getAttribute("aria-haspopup") === null);
      for (const label of actions.map((b) => (b.textContent ?? "").trim())) {
        await user.click(within(card).getByRole("button", { name: label }));
        const dialog = await screen.findByRole("dialog");
        await expectNoViolations(`${title}: ${label}`);
        await user.click(within(dialog).getByRole("button", { name: "Close dialog" }));
        await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
      }
      await user.click(screen.getByRole("button", { name: `Hide details for ${title}` }));
    }
  }, 20_000); // runs axe over many dialogs; slow on loaded CI runners
});

describe("keyboard: dialogs", () => {
  it("keeps Tab inside the dialog, both ways", async () => {
    installMock();
    const user = await openVault();
    await user.click(screen.getByRole("button", { name: /Quit/ }));
    const dialog = await screen.findByRole("dialog", { name: "Quit the app?" });
    const close = within(dialog).getByRole("button", { name: "Close dialog" });
    const cancel = within(dialog).getByRole("button", { name: "Cancel" });
    const confirm = within(dialog).getByRole("button", { name: "Quit" });
    expect(document.activeElement).toBe(cancel); // data-autofocus: the safe choice first

    await user.tab();
    expect(document.activeElement).toBe(confirm);
    await user.tab(); // past the last control: back to the first
    expect(document.activeElement).toBe(close);
    await user.tab({ shift: true }); // before the first: to the last
    expect(document.activeElement).toBe(confirm);
  });

  it("skips the controls of a hidden view (discard question)", async () => {
    installMock();
    const user = await openVault();
    await user.click(screen.getAllByRole("button", { name: /New entry/ })[0]!);
    const dialog = await screen.findByRole("dialog", { name: "New entry" });
    await user.selectOptions(within(dialog).getByLabelText("Kind"), "card");
    await user.type(within(dialog).getByLabelText("Title"), "half typed");
    escape(dialog); // dirty: asks first
    const keep = await within(dialog).findByRole("button", { name: "Keep editing" });
    expect(document.activeElement).toBe(keep);
    const discard = within(dialog).getByRole("button", { name: "Discard" });
    const close = within(dialog).getByRole("button", { name: "Close dialog" });
    await user.tab();
    expect(document.activeElement).toBe(discard);
    await user.tab(); // the form below is hidden: around to the close button
    expect(document.activeElement).toBe(close);

    escape(dialog); // Escape while asking: keep editing
    await waitFor(() => expect(within(dialog).queryByRole("button", { name: "Keep editing" })).toBeNull());
    expect((within(dialog).getByLabelText("Title") as HTMLInputElement).value).toBe("half typed");
  });

  it("returns the focus to the control that opened it: Escape, close button, menu item", async () => {
    installMock();
    const user = await openVault();
    const security = screen.getByRole("button", { name: /Security/ });
    await user.click(security);
    escape(await screen.findByRole("dialog", { name: "Security" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(document.activeElement).toBe(security);

    const browsers = screen.getByRole("button", { name: /Browsers/ });
    await user.click(browsers);
    await user.click(within(await screen.findByRole("dialog", { name: "Browsers" })).getByRole("button", { name: "Close dialog" }));
    expect(document.activeElement).toBe(browsers);

    const menuButton = screen.getByRole("button", { name: "Import / Export" });
    menuButton.focus();
    await user.keyboard("{ArrowDown}");
    expect(document.activeElement).toBe(await screen.findByRole("menuitem", { name: "Import from a file…" }));
    await user.keyboard("{End}");
    expect(document.activeElement).toBe(screen.getByRole("menuitem", { name: "Export selected…" }));
    await user.keyboard("{ArrowUp}");
    expect(document.activeElement).toBe(screen.getByRole("menuitem", { name: "Export…" }));
    await user.keyboard("{Enter}");
    escape(await screen.findByRole("dialog", { name: "Export entries" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(document.activeElement).toBe(menuButton);
  });

  it("closes a menu with Escape and puts the focus back on its button", async () => {
    installMock();
    const user = await openVault();
    const menuButton = screen.getByRole("button", { name: "Import / Export" });
    menuButton.focus();
    await user.keyboard("{Enter}");
    expect(menuButton.getAttribute("aria-expanded")).toBe("true");
    await user.keyboard("{ArrowUp}"); // wraps to the last item
    expect(document.activeElement).toBe(screen.getByRole("menuitem", { name: "Export selected…" }));
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("menu")).toBeNull();
    expect(document.activeElement).toBe(menuButton);
  });
});

describe("keyboard: list", () => {
  afterEach(() => window.localStorage.clear());

  it("opens an entry with Enter and Space on its row; the toggle says so", async () => {
    installMock();
    const user = await openVault();
    const row = screen.getByRole("button", { name: (name) => name.startsWith("Bank") });
    row.focus();
    await user.keyboard("{Enter}");
    expect(row.getAttribute("aria-expanded")).toBe("true");
    await user.keyboard(" ");
    expect(row.getAttribute("aria-expanded")).toBe("false");
  });

  it('"/" goes to the search, unless set off in the footer (single-key shortcut, WCAG 2.1.4)', async () => {
    installMock();
    const user = await openVault();
    const search = screen.getByRole("searchbox", { name: "Search entries" });
    await user.keyboard("/");
    expect(document.activeElement).toBe(search);

    const toggle = screen.getByRole("checkbox", { name: "Key / jumps to the search" });
    expect((toggle as HTMLInputElement).checked).toBe(true);
    await user.click(toggle);
    expect(window.localStorage.getItem("hatchlock.slashShortcut")).toBe("off");
    toggle.blur();
    fireEvent.keyDown(document.body, { key: "/" });
    expect(document.activeElement).not.toBe(search);
    expect(document.querySelector(".search-kbd")).toBeNull(); // no hint for a shortcut that is off

    await user.click(toggle);
    expect(window.localStorage.getItem("hatchlock.slashShortcut")).toBeNull();
  });

  it("names a filter by its visible label first (WCAG 2.5.3)", async () => {
    installMock();
    await openVault();
    const nav = screen.getByRole("navigation", { name: "Filter entries" });
    for (const chip of within(nav).getAllByRole("button")) {
      const visible = (chip.textContent ?? "").replace(/\s+/g, " ").trim().split(" ")[0]!;
      expect(chip.getAttribute("aria-label")?.toLowerCase()).toContain(visible.toLowerCase());
    }
  });
});

describe("live regions", () => {
  it("announces a browser pairing request through a region that was there before", async () => {
    const mock = installMock();
    await openVault();
    const region = document.querySelector<HTMLElement>(".browser-announcer")!;
    expect(region).not.toBeNull();
    expect(region.textContent).not.toContain("A browser asks to connect");
    mock.server.bridge.begin("Chrome", "Work profile");
    fireEvent.focus(window); // the state is asked for again whenever the window gets the focus
    await waitFor(() => expect(region.textContent).toContain("A browser asks to connect"));
    expect(document.querySelector(".browser-announcer")).toBe(region);
  });

  it("keeps the toasts in regions that exist before any toast", async () => {
    installMock();
    const user = await openVault();
    const polite = document.querySelector(".toasts [role=status]");
    expect(polite).not.toBeNull();
    expect(document.querySelector(".toasts [role=alert]")).not.toBeNull();
    await user.click(screen.getByRole("button", { name: "Copy password for github.com" }));
    await waitFor(() => expect(polite!.textContent).not.toBe(""));
  });
});
