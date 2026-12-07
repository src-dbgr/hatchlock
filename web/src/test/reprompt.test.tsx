// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { parseSecretFrame } from "../lib/secretFrame";
import { DEV_KEY_FILE, formError, installMock, renderApp, SAMPLE_MASTER, text, toasts, waitForVault } from "./harness";

async function openEntry(title: string) {
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await user.click(await screen.findByRole("button", { name: `Show details for ${title}` }));
  const card = document.getElementById(screen.getByRole("button", { name: `Hide details for ${title}` }).getAttribute("aria-controls")!)!;
  return { user, card };
}

describe("re-prompt", () => {
  it("asks for the master passphrase, opens the entries with POST /api/reprompt and repeats the request", async () => {
    const mock = installMock();
    const { user, card } = await openEntry("Jane Doe");
    expect(within(card.closest("li")!).getByText("Asks for the master passphrase")).toBeTruthy();
    const show = within(card).getByRole("button", { name: "Show Passport of Jane Doe" });
    await user.click(show);
    const dialog = await screen.findByRole("dialog", { name: "Master passphrase needed" });
    expect(within(dialog).getByText(/stay open for two minutes/)).toBeTruthy();

    await user.type(within(dialog).getByLabelText("Master passphrase"), "wrong master passphrase");
    await user.click(within(dialog).getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(formError()).toBe("The master passphrase is wrong."));
    expect((within(dialog).getByLabelText("Master passphrase") as HTMLInputElement).value).toBe("");

    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Confirm" }));
    expect(await within(card).findByText("X1234567")).toBeTruthy();
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const reprompts = mock.callsTo("POST", "/api/reprompt");
    expect(reprompts).toHaveLength(2);
    expect(parseSecretFrame(reprompts[1]!.body, 3).map(text)).toEqual(["\u0001", "", SAMPLE_MASTER]);
    await waitFor(() => expect(document.activeElement).toBe(within(card).getByRole("button", { name: "Hide Passport of Jane Doe" })));

    // the window is open: a copy does not ask again
    await user.click(within(card).getByRole("button", { name: "Copy Passport of Jane Doe" }));
    await waitFor(() => expect(toasts()).toContain("Passport copied. The clipboard clears in 20 s."));
    expect(mock.callsTo("POST", "/api/reprompt")).toHaveLength(2);
  });

  it("cancelling shows nothing and reports no error", async () => {
    installMock();
    const { user, card } = await openEntry("Jane Doe");
    await user.click(within(card).getByRole("button", { name: "Copy Passport of Jane Doe" }));
    const dialog = await screen.findByRole("dialog", { name: "Master passphrase needed" });
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(toasts()).toEqual([]);
    expect(within(card).queryByText("X1234567")).toBeNull();
  });

  it("asks for the key file of a vault that needs one", async () => {
    const mock = installMock({ keyFile: "required", initial: "unlocked" });
    const { user, card } = await openEntry("Jane Doe");
    await user.click(within(card).getByRole("button", { name: "Show Passport of Jane Doe" }));
    const dialog = await screen.findByRole("dialog", { name: "Master passphrase needed" });
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.upload(within(dialog).getByLabelText("Key file"), new File([`${DEV_KEY_FILE}\n`], "vault.key"));
    await user.click(within(dialog).getByRole("button", { name: "Confirm" }));
    expect(await within(card).findByText("X1234567")).toBeTruthy();
    expect(parseSecretFrame(mock.callsTo("POST", "/api/reprompt")[0]!.body, 3).map(text)).toEqual(["\u0001", DEV_KEY_FILE, SAMPLE_MASTER]);
  });

  it("a one-time code of such an entry waits for Show", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const id = vault.idOf("github.com");
    const d = vault.getDetails(id);
    vault.editContent(id, { ...d, reprompt: true });
    const { user, card } = await openEntry("github.com");
    const show = await within(card).findByRole("button", { name: "Show One-time code of github.com" });
    expect(screen.queryByRole("dialog")).toBeNull(); // opening the entry alone never asks
    await user.click(show);
    const dialog = await screen.findByRole("dialog", { name: "Master passphrase needed" });
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Confirm" }));
    expect(await within(card).findByText(/^\d{3} \d{3}$/)).toBeTruthy();
  });

  it("is set without asking and cleared only after the master passphrase", async () => {
    const mock = installMock();
    const { user, card } = await openEntry("Visa");
    const id = mock.server.dir.current.idOf("Visa");
    const content = () => mock.callsTo("PUT", `/api/entries/${id}/content`).map((c) => JSON.parse(text(c.body)).reprompt);

    await user.click(within(card).getByRole("button", { name: /Edit/ }));
    let dialog = await screen.findByRole("dialog", { name: "Edit Visa" });
    await user.click(within(dialog).getByRole("checkbox", { name: "Ask for the master passphrase before showing secrets" }));
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(content()).toEqual([true]);
    expect(mock.callsTo("POST", "/api/reprompt")).toHaveLength(0);

    await user.click(within(card).getByRole("button", { name: /Edit/ }));
    dialog = await screen.findByRole("dialog", { name: "Edit Visa" });
    await user.click(within(dialog).getByRole("checkbox", { name: "Ask for the master passphrase before showing secrets" }));
    expect(within(dialog).getByText("Turning this off asks for the master passphrase once more.")).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    const ask = await screen.findByRole("dialog", { name: "Master passphrase needed" });
    await user.type(within(ask).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(ask).getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(content()).toEqual([true, false, false]); // refused once, repeated after the re-entry
    expect(mock.server.dir.current.getDetails(id).reprompt).toBe(false);
  });

  it("guards the password of a login and its moved notes", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const id = vault.idOf("router admin");
    vault.editContent(id, { ...vault.getDetails(id), reprompt: true });
    const { user, card } = await openEntry("router admin");
    await user.click(within(card).getByRole("button", { name: "Show notes of router admin" }));
    const ask = await screen.findByRole("dialog", { name: "Master passphrase needed" });
    await user.type(within(ask).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(ask).getByRole("button", { name: "Confirm" }));
    expect(await within(card).findByText(/Factory reset/)).toBeTruthy();
    await user.click(within(card).getAllByRole("button", { name: "Show" })[0]!);
    await waitFor(() => expect(card.querySelector("code.password")).not.toBeNull());
    expect(mock.callsTo("POST", "/api/reprompt")).toHaveLength(1);
  });
});
