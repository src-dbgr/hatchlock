// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { rememberedBreachFile } from "../lib/breachFile";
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

  it("looks the passwords up in a Pwned Passwords file and remembers its path", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await screen.findByText("Visa");
    mock.server.dir.current.createStored({ site: "Old forum", url: "", username: "", notes: "" }, "Leaked-But-Long-Passphrase-7");

    await user.click(screen.getByRole("button", { name: /Check passwords/ }));
    const dialog = await screen.findByRole("dialog", { name: "Password health" });
    await within(dialog).findByText(/^Checked \d+ passwords\./);
    expect(within(dialog).queryByRole("region", { name: /^Leaked/ })).toBeNull();

    const field = within(dialog).getByLabelText("Pwned Passwords file");
    // a mounted network drive is not recognised, so its risk is said where the path is chosen
    const hint = document.getElementById(field.getAttribute("aria-describedby")!)!.textContent;
    expect(hint).toContain("a network drive’s server sees which parts are read");
    expect(hint).not.toContain("nothing is sent");
    await user.type(field, "/data/notes.md");
    await user.click(within(dialog).getByRole("button", { name: "Check against file" }));
    expect((await within(dialog).findByRole("alert")).textContent).toContain("not a Pwned Passwords file");

    await user.clear(field);
    await user.type(field, "/data/pwnedpasswords.txt");
    await user.click(within(dialog).getByRole("button", { name: "Check against file" }));
    const leaked = await within(dialog).findByRole("region", { name: /^Leaked/ });
    expect(within(dialog).queryByRole("alert")).toBeNull();
    expect(within(dialog).getByText(/also against the Pwned Passwords file/)).toBeTruthy();
    expect(within(leaked).getAllByRole("button").map((b) => b.getAttribute("aria-label"))).toEqual(["Show City library", "Show netflix.com", "Show Old forum"]);
    expect(within(leaked).getByText("seen 48,211 times")).toBeTruthy();
    expect(within(leaked).getByText("seen 2 times")).toBeTruthy();
    expect(mock.callsTo("POST", "/api/health")).toHaveLength(2);
    expect(mock.server.breachFile).toBe("/data/pwnedpasswords.txt");
    expect(rememberedBreachFile()).toBe("/data/pwnedpasswords.txt"); // at once, without another state
    expect(localStorage.getItem("hatchlock.breachFile")).toBeNull();
    expect(dialog.textContent).not.toContain("Leaked-But-Long-Passphrase-7");
  });

  it("forgets the remembered file, and says so if that fails", async () => {
    const mock = installMock({ breachFile: "/data/pwnedpasswords.txt" });
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await screen.findByText("Visa");
    await user.click(screen.getByRole("button", { name: /Check passwords/ }));
    const dialog = await screen.findByRole("dialog", { name: "Password health" });
    const field = (await within(dialog).findByLabelText("Pwned Passwords file")) as HTMLInputElement;
    expect(field.value).toBe("/data/pwnedpasswords.txt");
    expect(
      within(dialog).getByText(/^New master and export passphrases are checked against \/data\/pwnedpasswords\.txt too, only when you set them/),
    ).toBeTruthy();

    let fail = true;
    mock.overrides.push((method) =>
      fail && method === "DELETE"
        ? new Response(JSON.stringify({ error: "x", reason: "SETTING_NOT_CHANGED" }), { status: 500, headers: { "Content-Type": "application/json" } })
        : null,
    );
    await user.click(within(dialog).getByRole("button", { name: "Forget this file" }));
    expect((await within(dialog).findByRole("alert")).textContent).toContain("could not be changed");
    expect(rememberedBreachFile()).toBe("/data/pwnedpasswords.txt");

    fail = false;
    await user.click(within(dialog).getByRole("button", { name: "Forget this file" }));
    await waitFor(() => expect(within(dialog).queryByRole("button", { name: "Forget this file" })).toBeNull());
    expect(field.value).toBe("");
    expect(document.activeElement).toBe(field);
    expect(within(dialog).queryByRole("alert")).toBeNull();
    expect(mock.server.breachFile).toBeNull();
    expect(rememberedBreachFile()).toBe("");
  });

  it("says when the path is remembered only until the app stops, or not at all", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await screen.findByText("Visa");
    await user.click(screen.getByRole("button", { name: /Check passwords/ }));
    const dialog = await screen.findByRole("dialog", { name: "Password health" });
    let kept: "untilStop" | "no" = "untilStop";
    mock.overrides.push((method, url) =>
      method === "POST" && url === "/api/health"
        ? new Response(
            JSON.stringify({ checked: 0, issues: [], skipped: [], breachChecked: true, duplicates: [], breachFile: kept === "no" ? null : "/x.txt", breachFileRemembered: kept }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          )
        : null,
    );
    await user.type(await within(dialog).findByLabelText("Pwned Passwords file"), "/x.txt");
    await user.click(within(dialog).getByRole("button", { name: "Check against file" }));
    await within(dialog).findByText(/only until the app stops/);
    kept = "no";
    await user.click(within(dialog).getByRole("button", { name: "Check against file" }));
    await within(dialog).findByText(/cannot remember the path/);
    expect(within(dialog).queryByText(/only until the app stops/)).toBeNull();
  });

  it("opens at the entry a browser asked about, once, and tells the app it was shown", async () => {
    const mock = installMock({ bridge: "demo" });
    const vault = mock.server.dir.current;
    const forum = vault.createStored({ site: "Forum", url: "", username: "kim", notes: "" }, "Same-Long-Passphrase-42");
    vault.createStored({ site: "Shop", url: "", username: "", notes: "" }, "Same-Long-Passphrase-42");
    const focus = mock.server.bridge.askHealth(forum.id);
    renderApp();
    await waitForVault();

    const dialog = await screen.findByRole("dialog", { name: "Password health" });
    await within(dialog).findByText(/^Checked \d+ passwords\./);
    const current = dialog.querySelectorAll('.health-item[aria-current="true"]');
    expect(current.length).toBeGreaterThan(0);
    for (const row of current) expect(row.textContent).toContain("Forum");
    await waitFor(() => expect(document.activeElement?.getAttribute("aria-label")).toBe("Show Forum"));
    expect(mock.calls.filter((c) => c.url === `/api/browsers/health/${focus.id}/shown`)).toHaveLength(1);
    expect(mock.server.bridge.healthFocus).toBeNull();
  });

  it("never opens over another dialog: a notice says a browser asked", async () => {
    const mock = installMock({ bridge: "demo" });
    const user = userEvent.setup();
    const forum = mock.server.dir.current.createStored({ site: "Forum", url: "", username: "kim", notes: "" }, "Same-Long-Passphrase-42");
    renderApp();
    await waitForVault();
    await screen.findByText("Forum");
    await user.click(screen.getByRole("button", { name: /Check passwords/ }));
    const dialog = await screen.findByRole("dialog", { name: "Password health" });
    await within(dialog).findByText(/^Checked \d+ passwords\./);
    const focus = mock.server.bridge.askHealth(forum.id);
    window.dispatchEvent(new Event("focus"));
    expect(await screen.findByText("A browser asked to show the password check for Forum. Open Check passwords when you are done here.")).toBeTruthy();
    expect(screen.getAllByRole("dialog")).toHaveLength(1);
    expect(dialog.querySelector('.health-item[aria-current="true"]')).toBeNull();
    await waitFor(() => expect(mock.calls.filter((c) => c.url === `/api/browsers/health/${focus.id}/shown`)).toHaveLength(1));
  });

  it("lists passwords set more than a year ago", async () => {
    installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await screen.findByText("Visa");
    await user.click(screen.getByRole("button", { name: /Check passwords/ }));
    const dialog = await screen.findByRole("dialog", { name: "Password health" });
    const old = await within(dialog).findByRole("region", { name: /^Not changed for over a year/ });
    expect(within(old).getAllByRole("button").map((b) => b.getAttribute("aria-label"))).toEqual(["Show netflix.com"]);
    expect(within(old).getByText(/^set /)).toBeTruthy();
  });

  it("lists duplicates of a read-only vault but offers no trash", async () => {
    const mock = installMock({ readOnly: "NOT_WRITABLE" });
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(await screen.findByRole("button", { name: /Check passwords/ }));
    const dialog = await screen.findByRole("dialog", { name: "Password health" });
    const section = await within(dialog).findByRole("region", { name: /^Possible duplicates/ });
    const trash = within(section).getAllByRole("button", { name: /to the trash$/ })[0]!;
    expect(trash.getAttribute("aria-disabled")).toBe("true");
    await user.click(trash);
    expect(screen.queryByRole("dialog", { name: /to the trash\?$/ })).toBeNull();
    expect(mock.calls.filter((c) => c.url.split("?")[0]!.endsWith("/trash"))).toHaveLength(0);
  });

  it("lists possible duplicates and moves one to the trash after a confirmation", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await screen.findByText("Visa");
    const vault = mock.server.dir.current;
    const ids = vault.list().filter((e) => e.username.toLowerCase() === "jane@example.org" && /store/i.test(e.site)).map((e) => e.id);
    expect(ids).toHaveLength(2);
    // a third login for the same account joins the group; the trash never counts
    const third = vault.createStored({ site: "STORE.EXAMPLE", url: "", username: "jane@example.org", notes: "" }, "Other-Long-Passphrase-31");

    await user.click(screen.getByRole("button", { name: /Check passwords/ }));
    const dialog = await screen.findByRole("dialog", { name: "Password health" });
    const section = await within(dialog).findByRole("region", { name: "Possible duplicates (1)" });
    const groupOf = () => within(within(dialog).getByRole("region", { name: /^Possible duplicates/ })).getByRole("list", { name: /^Possible duplicates: / });
    const group = groupOf();
    expect(within(group).getAllByRole("listitem")).toHaveLength(3);
    expect(within(section).getByText("Different passwords")).toBeTruthy();
    expect(within(group).getByRole("button", { name: "Show Example Store" })).toBeTruthy();
    expect(dialog.textContent).not.toContain("Tidy-Lantern-Orbit-58");

    await user.click(within(group).getByRole("button", { name: "Move STORE.EXAMPLE to the trash" }));
    const confirm = await screen.findByRole("dialog", { name: "Move STORE.EXAMPLE to the trash?" });
    expect(confirm.textContent).toMatch(/restore it from there for 30 days/);
    await user.click(within(confirm).getByRole("button", { name: "Cancel" }));
    expect(mock.callsTo("POST", `/api/entries/${third.id}/trash`)).toHaveLength(0);

    await user.click(within(group).getByRole("button", { name: "Move STORE.EXAMPLE to the trash" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Move STORE.EXAMPLE to the trash?" })).getByRole("button", { name: "Move to trash" }));
    await waitFor(() => expect(mock.callsTo("POST", `/api/entries/${third.id}/trash`)).toHaveLength(1));
    await waitFor(() => expect(within(groupOf()).getAllByRole("listitem")).toHaveLength(2));
    expect(within(groupOf()).queryByText("STORE.EXAMPLE")).toBeNull();

    // the last but one: the group of one is gone, and with it the section
    await user.click(within(groupOf()).getByRole("button", { name: "Move store.example to the trash" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Move store.example to the trash?" })).getByRole("button", { name: "Move to trash" }));
    await waitFor(() => expect(within(dialog).queryByRole("region", { name: /^Possible duplicates/ })).toBeNull());
    expect(mock.callsTo("POST", "/api/health")).toHaveLength(0);
    expect(mock.callsTo("GET", "/api/health")).toHaveLength(1);
    const store = vault.trash().find((e) => e.site === "store.example");
    expect(store && ids.includes(store.id)).toBe(true);
    expect(vault.trash().some((e) => e.id === third.id)).toBe(true);
    expect(screen.queryByText("store.example", { selector: ".entry-site" })).toBeNull();
  });
});
