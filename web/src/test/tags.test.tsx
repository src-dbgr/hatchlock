// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { parseSecretFrame } from "../lib/secretFrame";
import { formError, installMock, renderApp, text, toasts, waitForVault } from "./harness";

const titles = () => [...document.querySelectorAll(".entries .entry-site")].map((e) => e.textContent);

async function start() {
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await screen.findByText("Visa");
  return user;
}

describe("favourites", () => {
  it("are listed first, and the star marks and unmarks one", async () => {
    const mock = installMock();
    const user = await start();
    expect(titles()[0]).toBe("github.com");
    const star = screen.getByRole("button", { name: "Favourite: Visa" });
    expect(star.getAttribute("aria-pressed")).toBe("false");
    await user.click(star);
    await waitFor(() => expect(titles().slice(0, 2)).toEqual(["github.com", "Visa"]));
    expect(screen.getByRole("button", { name: "Favourite: Visa" }).getAttribute("aria-pressed")).toBe("true");
    const id = mock.server.dir.current.idOf("Visa");
    const [call] = mock.callsTo("PUT", `/api/entries/${id}/content`);
    expect(JSON.parse(text(call!.body))).toMatchObject({ favorite: true, reprompt: null, tags: ["finance"] });

    await user.click(screen.getByRole("button", { name: /^Favourites, 2$/ }));
    expect(titles()).toEqual(["github.com", "Visa"]);
  });
});

describe("tags", () => {
  it("filter the list like folders; the filter and the search combine", async () => {
    installMock();
    const user = await start();
    const nav = screen.getByRole("navigation", { name: "Filter entries" });
    expect(within(nav).getAllByRole("button").map((b) => b.getAttribute("aria-label"))).toEqual([
      "All entries, 11",
      "Favourites, 1",
      "Expired or expiring within 30 days, 2",
      "Tag dev, 1",
      "Tag finance, 2",
      "Tag personal, 1",
      "Tag work, 1",
    ]);
    await user.click(within(nav).getByRole("button", { name: "Tag finance, 2" }));
    expect(titles()).toEqual(["Bank", "Visa"]);
    expect(within(nav).getByRole("button", { name: "Tag finance, 2" }).getAttribute("aria-pressed")).toBe("true");
    await user.type(screen.getByLabelText("Search entries"), "cards");
    expect(titles()).toEqual(["Visa"]);
    await user.clear(screen.getByLabelText("Search entries"));
    await user.type(screen.getByLabelText("Search entries"), "nothing");
    expect(screen.getByText("No entries tagged finance match “nothing”.")).toBeTruthy();
    await user.clear(screen.getByLabelText("Search entries"));
    await user.click(within(nav).getByRole("button", { name: "All entries, 11" }));
    expect(titles()).toHaveLength(11);

    // a tag on an open entry applies its filter
    await user.click(screen.getByRole("button", { name: "Show details for github.com" }));
    await user.click(screen.getByRole("button", { name: "Show entries tagged work" }));
    expect(titles()).toEqual(["github.com"]);
  });

  it("are edited as a comma-separated list: trimmed, each once", async () => {
    const mock = installMock();
    const user = await start();
    await user.click(screen.getByRole("button", { name: "Show details for Gym locker" }));
    await user.click(screen.getByRole("button", { name: /Edit/ }));
    const dialog = await screen.findByRole("dialog", { name: "Edit Gym locker" });
    await user.type(within(dialog).getByLabelText(/^Tags/), " sport, Sport ,, personal ");
    await user.click(within(dialog).getByRole("checkbox", { name: /Favourite/ }));
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const id = mock.server.dir.current.idOf("Gym locker");
    expect(JSON.parse(text(mock.callsTo("PUT", `/api/entries/${id}/content`)[0]!.body))).toMatchObject({ tags: ["sport", "personal"], favorite: true });
    expect(screen.getByRole("button", { name: "Tag sport, 1" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Tag personal, 2" })).toBeTruthy();
  });

  it("refuses a tag that is too long before sending", async () => {
    const mock = installMock();
    const user = await start();
    await user.click(screen.getAllByRole("button", { name: /New entry/ })[0]!);
    const dialog = await screen.findByRole("dialog", { name: "New entry" });
    await user.selectOptions(within(dialog).getByLabelText("Kind"), "note");
    await user.type(within(dialog).getByLabelText("Title"), "Note");
    await user.type(within(dialog).getByLabelText(/^Tags/), "x".repeat(51));
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    expect(formError()).toBe("A tag can have at most 50 characters.");
    await user.clear(within(dialog).getByLabelText(/^Tags/));
    await user.type(within(dialog).getByLabelText(/^Tags/), "home");
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    await waitFor(() => expect(mock.callsTo("POST", "/api/entries/kinds")).toHaveLength(1));
    expect(JSON.parse(text(parseSecretFrame(mock.callsTo("POST", "/api/entries/kinds")[0]!.body, 1)[0]!))).toMatchObject({ tags: ["home"] });
  });

  it("are renamed on every entry at once from the tag filter", async () => {
    const mock = installMock();
    const user = await start();
    const nav = screen.getByRole("navigation", { name: "Filter entries" });
    expect(within(nav).queryByRole("button", { name: /Rename tag/ })).toBeNull();
    await user.click(within(nav).getByRole("button", { name: "Tag finance, 2" }));
    await user.click(within(nav).getByRole("button", { name: /Rename tag/ }));
    const dialog = await screen.findByRole("dialog", { name: "Rename tag finance" });
    const input = within(dialog).getByLabelText(/^New name/);
    await user.clear(input);
    await user.type(input, "a,b");
    await user.click(within(dialog).getByRole("button", { name: "Rename" }));
    expect(formError()).toBe("A tag cannot contain a comma.");
    expect(mock.callsTo("POST", "/api/tags/rename")).toHaveLength(0);
    await user.clear(input);
    await user.type(input, " Money ");
    await user.click(within(dialog).getByRole("button", { name: "Rename" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const calls = mock.callsTo("POST", "/api/tags/rename");
    expect(calls).toHaveLength(1);
    expect(JSON.parse(text(calls[0]!.body))).toEqual({ from: "finance", to: "Money" });
    expect(toasts()).toContain("Tag renamed to Money on 2 entries.");
    await waitFor(() => expect(within(nav).getByRole("button", { name: "Tag Money, 2" }).getAttribute("aria-pressed")).toBe("true"));
    expect(within(nav).queryByRole("button", { name: /Tag finance/ })).toBeNull();
    expect(titles()).toEqual(["Bank", "Visa"]);
  });
});
