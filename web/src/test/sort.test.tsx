// @vitest-environment jsdom
import { act, cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import { setLanguage } from "../i18n";
import { axeViolations } from "./axe";
import { installMock, renderApp, waitForVault } from "./harness";

/** The titles of the list, in its order. */
const titles = () => screen.getAllByRole("button", { name: /^Show details for / }).map((b) => b.getAttribute("aria-label")!.replace(/^Show details for /, ""));

async function openVault() {
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await screen.findByText("github.com");
  return user;
}

describe("order of the list", () => {
  afterEach(() => window.localStorage.clear());

  it("applies to the list, the search results and the selection, without asking the server again", async () => {
    const mock = installMock();
    const user = await openVault();
    const select = screen.getByRole("combobox", { name: "Sort by" });
    expect((select as HTMLSelectElement).value).toBe("name");
    const az = titles();
    expect(az[0]).toBe("github.com"); // the favourite
    const lists = mock.callsTo("GET", "/api/entries").length;

    await user.selectOptions(select, "Name Z–A");
    const za = titles();
    expect(za[0]).toBe("github.com"); // favourites stay first
    expect(za.slice(1)).toEqual(az.slice(1).reverse());
    expect(mock.callsTo("GET", "/api/entries")).toHaveLength(lists);

    await user.type(screen.getByRole("searchbox", { name: "Search entries" }), "jane");
    const found = titles();
    expect(found.length).toBeGreaterThan(1);
    expect(found).toEqual(za.filter((title) => found.includes(title)));
    await user.selectOptions(select, "Name A–Z");
    expect(titles()).toEqual([...found].reverse());

    await user.click(screen.getByRole("button", { name: "Import / Export" }));
    await user.click(await screen.findByRole("menuitem", { name: "Export selected…" }));
    await screen.findByRole("region", { name: "Selection for the export" });
    const checks = screen.getAllByRole("checkbox", { name: /^Select (?!all)/ }).map((c) => c.getAttribute("aria-label") ?? "");
    expect(checks.length).toBe(found.length);
    await user.selectOptions(select, "Name Z–A");
    expect(titles()).toEqual(found);
  });

  it("is remembered in this browser", async () => {
    installMock();
    const user = await openVault();
    await user.selectOptions(screen.getByRole("combobox", { name: "Sort by" }), "Changed: newest first");
    expect(window.localStorage.getItem("hatchlock.sort")).toBe("-changed");
    cleanup();
    installMock();
    await openVault();
    expect((screen.getByRole("combobox", { name: "Sort by" }) as HTMLSelectElement).value).toBe("-changed");
  });

  it("sorts by the times the list already has: created and last changed", async () => {
    const mock = installMock();
    const stored = (mock.server.dir.current as unknown as { entries: Map<string, { site: string; created: string; updated: string }> }).entries;
    const set = (site: string, created: string, updated: string) => Object.assign([...stored.values()].find((e) => e.site === site)!, { created, updated });
    set("router admin", "2020-01-01T00:00:00Z", "2030-01-01T00:00:00Z");
    set("Bank", "2031-01-01T00:00:00Z", "2019-01-01T00:00:00Z");
    window.localStorage.setItem("hatchlock.sort", "-changed");
    const user = await openVault();
    expect(titles().slice(0, 2)).toEqual(["github.com", "router admin"]);
    expect(titles().at(-1)).toBe("Bank");
    await user.selectOptions(screen.getByRole("combobox", { name: "Sort by" }), "Created: newest first");
    expect(titles().slice(0, 2)).toEqual(["github.com", "Bank"]);
    await user.selectOptions(screen.getByRole("combobox", { name: "Sort by" }), "Created: oldest first");
    expect(titles().slice(0, 2)).toEqual(["github.com", "router admin"]);
  });

  it("has a visible label, works in German and passes axe, also with the hint of the filter Expiring", async () => {
    installMock();
    const user = await openVault();
    expect(screen.getByText("Sort by").tagName).toBe("LABEL");
    expect(await axeViolations()).toEqual([]);
    await user.click(screen.getByRole("button", { name: /^Expiring/ }));
    const select = screen.getByRole("combobox", { name: "Sort by" });
    expect(select.getAttribute("aria-describedby")).toBeTruthy();
    expect(document.getElementById(select.getAttribute("aria-describedby")!)?.textContent).toMatch(/earliest expiry/);
    expect(await axeViolations()).toEqual([]);
    await act(() => setLanguage("de"));
    const de = screen.getByRole("combobox", { name: "Sortieren nach" });
    expect(within(de).getByRole("option", { name: "Geändert: neueste zuerst" })).toBeTruthy();
    expect(await axeViolations()).toEqual([]);
    await act(() => setLanguage("en"));
  });
});
