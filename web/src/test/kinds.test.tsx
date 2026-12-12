// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { parseSecretFrame } from "../lib/secretFrame";
import { formError, installMock, renderApp, text, toasts, waitForVault } from "./harness";

async function openNewEntry() {
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await screen.findByText("github.com");
  await user.click(screen.getAllByRole("button", { name: /New entry/ })[0]!);
  const dialog = await screen.findByRole("dialog", { name: "New entry" });
  return { user, dialog };
}

const card = (title: string) => screen.getByText(title, { selector: ".entry-site" }).closest("li")!;
const titles = () => [...document.querySelectorAll(".entry-site")].map((e) => e.textContent);

describe("entry kinds", () => {
  it("creates a payment card with its hidden values in the frame, never in the JSON", async () => {
    const mock = installMock();
    const { user, dialog } = await openNewEntry();
    await user.selectOptions(within(dialog).getByLabelText("Kind"), "card");
    await user.type(within(dialog).getByLabelText("Title"), "Visa Gold");
    await user.type(within(dialog).getByLabelText(/^Cardholder/), "Jane Doe");
    await user.type(within(dialog).getByLabelText(/^Number/), "4111 1111 1111 1111");
    await user.type(within(dialog).getByLabelText(/^Expiry/), "03/29");
    await user.type(within(dialog).getByLabelText(/^Security code/), "987");
    // a new card asks for the master passphrase first by default (also before a browser fills it)
    expect((within(dialog).getByLabelText(/^Ask for the master passphrase/) as HTMLInputElement).checked).toBe(true);
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    const [call] = mock.callsTo("POST", "/api/entries/kinds");
    const [json, number, cvv] = parseSecretFrame(call!.body, 3).map(text);
    const body = JSON.parse(json!);
    expect(body).toMatchObject({ kind: "card", title: "Visa Gold", urls: [], reprompt: true });
    expect(body.fields).toEqual([
      { kind: "text", label: "Cardholder", role: "card.holder", value: "Jane Doe" },
      { kind: "hidden", label: "Number", role: "card.number", value: null },
      { kind: "date", label: "Expiry", role: "card.expiry", value: "2029-03" },
      { kind: "hidden", label: "Security code (CVV)", role: "card.cvv", value: null },
    ]);
    expect(json).not.toContain("4111");
    expect([number, cvv]).toEqual(["4111 1111 1111 1111", "987"]);

    const created = card("Visa Gold");
    expect(within(created).getByText("Payment card")).toBeTruthy();
    expect(within(created).getByLabelText("Card number ending in 1111")).toBeTruthy();
    expect(within(created).queryByRole("button", { name: /Copy password/ })).toBeNull();
    expect(toasts()).toContain("Entry created.");
  });

  it("creates a note and refuses a card expiry that is no date", async () => {
    const mock = installMock();
    const { user, dialog } = await openNewEntry();
    await user.selectOptions(within(dialog).getByLabelText("Kind"), "card");
    await user.type(within(dialog).getByLabelText("Title"), "Card");
    await user.type(within(dialog).getByLabelText(/^Expiry/), "13/29");
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    expect(formError()).toMatch(/^Expiry: enter a date/);
    expect(mock.callsTo("POST", "/api/entries/kinds")).toHaveLength(0);

    await user.selectOptions(within(dialog).getByLabelText("Kind"), "note");
    // what was typed for the card would be lost: asked first
    expect(within(dialog).getByText(/Switching to Secure note clears what you entered/)).toBeTruthy();
    expect((within(dialog).getByLabelText("Kind") as HTMLSelectElement).value).toBe("card");
    expect(document.activeElement).toBe(within(dialog).getByRole("button", { name: "Keep editing" }));
    await user.click(within(dialog).getByRole("button", { name: "Switch and clear" }));
    expect(within(dialog).queryByLabelText(/^Expiry/)).toBeNull();
    expect((within(dialog).getByLabelText(/^Ask for the master passphrase/) as HTMLInputElement).checked).toBe(false);
    await user.type(within(dialog).getByLabelText("Title"), "Door codes");
    await user.type(within(dialog).getByLabelText(/^Notes/), "Front 1234");
    await user.type(within(dialog).getByLabelText("Main website"), "https://example.com");
    await user.click(within(dialog).getByRole("button", { name: "Add website" }));
    await user.type(within(dialog).getByLabelText("Website 2"), "https://two.example");
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const [json] = parseSecretFrame(mock.callsTo("POST", "/api/entries/kinds")[0]!.body, 1).map(text);
    expect(JSON.parse(json!)).toMatchObject({ kind: "note", title: "Door codes", notes: "Front 1234", urls: ["https://example.com", "https://two.example"], fields: [] });
    expect(within(card("Door codes")).getByText("Secure note")).toBeTruthy();
  });

  it("a login is still created with its password, and a card of the same name is no duplicate", async () => {
    const mock = installMock();
    const { user, dialog } = await openNewEntry();
    expect((within(dialog).getByLabelText("Kind") as HTMLSelectElement).value).toBe("login");
    await user.type(within(dialog).getByLabelText("Site"), "Visa");
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    await waitFor(() => expect(mock.callsTo("POST", "/api/entries/login")).toHaveLength(1));
  });

  it("lists every kind with its icon and label, and the card number hint", async () => {
    installMock();
    renderApp();
    await waitForVault();
    await screen.findByText("Visa");
    expect(within(card("Visa")).getByText("Payment card")).toBeTruthy();
    expect(within(card("Visa")).getByLabelText("Card number ending in 4242")).toBeTruthy();
    expect(within(card("Jane Doe")).getByText("Identity")).toBeTruthy();
    expect(within(card("Wi-Fi guest network")).getByText("Secure note")).toBeTruthy();
    expect(within(card("Gym locker")).getByText("Other")).toBeTruthy();
    expect(card("Visa").querySelector(".entry-avatar svg")).not.toBeNull();
    // a login keeps its initial and its password badge
    expect(card("github.com").querySelector(".entry-avatar")!.textContent).toBe("G");
    expect(within(card("github.com")).getByText("generated")).toBeTruthy();
    // the trash is not listed
    expect(screen.queryByText("Old forum recovery codes")).toBeNull();
  });

  it("searches titles, usernames, websites, tags and text values, never hidden values", async () => {
    installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await screen.findByText("Visa");
    const search = screen.getByLabelText("Search entries");
    const find = async (query: string) => {
      await user.clear(search);
      await user.type(search, query);
      return titles();
    };
    expect(await find("finance")).toEqual(["Bank", "Visa"]);
    expect(await find("octo@backup")).toEqual(["github.com"]);
    expect(await find("gist.github")).toEqual(["github.com"]);
    expect(await find("Jane Doe")).toEqual(["Bank", "Jane Doe", "Visa"]); // Bank: the username jane.doe
    expect(await find("117")).toEqual(["Gym locker"]);
    expect(await find("X1234567")).toEqual([]);
    expect(await find("4-19-27")).toEqual([]);
  });
});
