// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { formError, installMock, renderApp, text, waitForVault } from "./harness";

const titles = () => [...document.querySelectorAll(".entries .entry-site")].map((e) => e.textContent);
const row = (title: string) => screen.getByText(title, { selector: ".entry-site" }).closest("li")!;

async function start() {
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await screen.findByText("Visa");
  return user;
}

describe("expiry dates", () => {
  it("mark entries that expire within 30 days or have expired, and list them earliest first", async () => {
    installMock();
    const user = await start();
    expect(within(row("Visa")).getByText("Expires soon")).toBeTruthy();
    expect(within(row("Gym locker")).getByText("Expired")).toBeTruthy();
    expect(within(row("Bank")).queryByText(/Expire/)).toBeNull();

    await user.click(screen.getByRole("button", { name: "Expired or expiring within 30 days, 2" }));
    expect(titles()).toEqual(["Gym locker", "Visa"]);

    await user.click(screen.getByRole("button", { name: "Show details for Gym locker" }));
    const details = document.getElementById(screen.getByRole("button", { name: "Hide details for Gym locker" }).getAttribute("aria-controls")!)!;
    expect(within(details).getByText("Expires")).toBeTruthy();
    expect(within(details).getByText(/31 Jan 2026|Jan 31, 2026/)).toBeTruthy();
  });

  it("are set (also in the card form MM/YY) and cleared in Edit", async () => {
    const mock = installMock();
    const user = await start();
    const vault = mock.server.dir.current;
    const sent = (title: string) => mock.callsTo("PUT", `/api/entries/${vault.idOf(title)}/content`).map((c) => JSON.parse(text(c.body)).expires);

    await user.click(screen.getByRole("button", { name: "Show details for Bank" }));
    await user.click(screen.getByRole("button", { name: /Edit/ }));
    let dialog = await screen.findByRole("dialog", { name: "Edit Bank" });
    await user.type(within(dialog).getByLabelText(/^Expires/), "someday");
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    expect(formError()).toMatch(/^Expires: enter a date/);
    await user.clear(within(dialog).getByLabelText(/^Expires/));
    await user.type(within(dialog).getByLabelText(/^Expires/), "03/29");
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent("Bank")).toEqual(["2029-03"]);

    await user.click(screen.getByRole("button", { name: "Show details for Gym locker" }));
    await user.click(screen.getByRole("button", { name: /Edit/ }));
    dialog = await screen.findByRole("dialog", { name: "Edit Gym locker" });
    await user.click(within(dialog).getByRole("button", { name: "Clear expiry date" }));
    expect((within(dialog).getByLabelText(/^Expires/) as HTMLInputElement).value).toBe("");
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent("Gym locker")).toEqual([null]);
    expect(within(row("Gym locker")).queryByText("Expired")).toBeNull();
    expect(screen.getByRole("button", { name: "Expired or expiring within 30 days, 1" })).toBeTruthy();
  });
});
