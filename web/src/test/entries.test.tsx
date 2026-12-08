// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { parseSecretFrame } from "../lib/secretFrame";
import { DEV_KEY_FILE, escape, formError, installMock, renderApp, SAMPLE_MASTER, text, toasts, waitForVault } from "./harness";

/** The JSON and the password of the `i`-th POST /api/entries/login (frame: JSON, password, field values). */
function loginRequest(mock: ReturnType<typeof installMock>, i = 0) {
  const [json, password] = parseSecretFrame(mock.callsTo("POST", "/api/entries/login")[i]!.body, 2).map(text);
  return { body: JSON.parse(json!) as Record<string, unknown>, password };
}

async function openNewEntry() {
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await screen.findByText("github.com");
  await user.click(screen.getAllByRole("button", { name: /New entry/ })[0]!);
  const dialog = await screen.findByRole("dialog", { name: "New entry" });
  return { user, dialog };
}

describe("new entry", () => {
  it("creates an entry with a generated password", async () => {
    const mock = installMock();
    const { user, dialog } = await openNewEntry();
    await user.type(within(dialog).getByLabelText("Site"), "example.com");
    await user.type(within(dialog).getByLabelText(/^Username/), "me");
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    await screen.findByText("example.com");
    const { body, password } = loginRequest(mock);
    expect(body).toMatchObject({ title: "example.com", username: "me", urls: [], tags: [], favorite: false, expires: null, fields: [], policy: { length: 32 } });
    expect(password).toBe(""); // generated
    expect(mock.callsTo("POST", "/api/entries")).toHaveLength(0);
  });

  it("warns about a duplicate (same site and username, any case) and saves only after a second confirm", async () => {
    const mock = installMock();
    const { user, dialog } = await openNewEntry();
    await user.type(within(dialog).getByLabelText("Site"), "GitHub.com");
    await user.type(within(dialog).getByLabelText(/^Username/), "OctoCat");
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));

    expect(within(dialog).getByText(/There is already an entry for github\.com with the username octocat/)).toBeTruthy();
    expect(mock.callsTo("POST", "/api/entries/login")).toHaveLength(0);

    // Changing the username removes the warning; back to the duplicate, it was already confirmed once.
    await user.type(within(dialog).getByLabelText(/^Username/), "2");
    expect(within(dialog).queryByText(/There is already an entry/)).toBeNull();
    await user.type(within(dialog).getByLabelText(/^Username/), "{Backspace}");

    await user.click(within(dialog).getByRole("button", { name: "Create entry anyway" }));
    await waitFor(() => expect(mock.callsTo("POST", "/api/entries/login")).toHaveLength(1));
  });

  it("saves an existing password as a secret frame (fields JSON, password)", async () => {
    const mock = installMock();
    const { user, dialog } = await openNewEntry();
    await user.type(within(dialog).getByLabelText("Site"), "shop.example");
    await user.click(within(dialog).getByRole("radio", { name: /Save an existing password/ }));
    // "Password" labels a single group here: the choice; the input has its own name.
    expect(within(dialog).getAllByText("Password", { exact: true })).toHaveLength(1);
    await user.type(within(dialog).getByLabelText("Existing password"), "hunter2 secret");
    await user.click(within(dialog).getByRole("button", { name: "Save entry" }));
    await screen.findByText("shop.example");

    const { body, password } = loginRequest(mock);
    expect(body).toMatchObject({ title: "shop.example", policy: null });
    expect(password).toBe("hunter2 secret");
    expect(JSON.stringify(body)).not.toContain("hunter2");
  });

  it("shows the remaining characters for notes and enforces the field limits", async () => {
    installMock();
    const { user, dialog } = await openNewEntry();
    expect(within(dialog).getByText("4,000 characters left")).toBeTruthy();
    await user.type(within(dialog).getByLabelText(/^Notes/), "abc");
    expect(within(dialog).getByText("3,997 characters left")).toBeTruthy();
    expect(within(dialog).getByLabelText("Site").getAttribute("maxlength")).toBe("200");
    expect(within(dialog).getByLabelText(/^URL/).getAttribute("maxlength")).toBe("2000");
    expect(within(dialog).getByLabelText(/^Username/).getAttribute("maxlength")).toBe("200");
    expect(within(dialog).getByLabelText(/^Notes/).getAttribute("maxlength")).toBe("4000");
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    expect(formError()).toBe("Enter a site name.");
  });

  it("asks before Escape or a backdrop click discards a dirty form", async () => {
    installMock();
    const { user, dialog } = await openNewEntry();

    // Clean form: Escape closes right away.
    escape(dialog as HTMLElement);
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New entry" })).toBeNull());

    await user.click(screen.getAllByRole("button", { name: /New entry/ })[0]!);
    const again = await screen.findByRole("dialog", { name: "New entry" });
    await user.type(within(again).getByLabelText("Site"), "half typed");
    escape(again as HTMLElement);
    expect(within(again).getByText(/Discard your changes\?/)).toBeTruthy();
    await user.click(within(again).getByRole("button", { name: "Keep editing" }));
    expect((within(again).getByLabelText("Site") as HTMLInputElement).value).toBe("half typed");

    // Backdrop click (press and release outside the dialog box).
    fireEvent.mouseDown(again, { clientX: 5000, clientY: 5000 });
    fireEvent.click(again, { clientX: 5000, clientY: 5000 });
    expect(within(again).getByText(/Discard your changes\?/)).toBeTruthy();
    await user.click(within(again).getByRole("button", { name: "Discard" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New entry" })).toBeNull());
  });
});

describe("saved passwords", () => {
  it("changes a saved password; the old one becomes previous password 1", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(await screen.findByRole("button", { name: "Show details for City library" }));
    const card = document.getElementById(screen.getByText("City library").closest("li")!.id)!;
    expect(within(card).getByText("Previous password 1")).toBeTruthy();
    expect(within(card).getByText("(most recent)")).toBeTruthy();
    await user.click(within(card).getByRole("button", { name: /Change password/ }));
    const dialog = await screen.findByRole("dialog", { name: "Change saved password for City library" });
    await user.type(within(dialog).getByLabelText("New password"), "9999");
    await user.click(within(dialog).getByRole("button", { name: "Save password" }));
    await waitFor(() => expect([formError(), toasts(), screen.queryByRole("dialog")]).toEqual([null, expect.anything(), null]));

    const [call] = mock.callsTo("PUT", mock.calls.find((c) => c.method === "PUT")!.url);
    expect(call!.url).toMatch(/^\/api\/entries\/.+\/password$/);
    expect(text(call!.body)).toBe("9999");
    expect(within(card).getByText("Previous password 2")).toBeTruthy();
  });
});

describe("shown passwords after a change", () => {
  it("hides a shown current or previous password when the entry gets a new password", async () => {
    installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(await screen.findByRole("button", { name: "Show details for github.com" }));
    const card = document.getElementById(screen.getByText("github.com", { selector: ".entry-site" }).closest("li")!.id)!;
    const shownPasswords = () => [...card.querySelectorAll("code.password")].map((c) => c.textContent);

    // Show the current password, then rotate: the old value must not stay on screen as "current".
    await user.click(within(card).getAllByRole("button", { name: "Show" })[0]!);
    await waitFor(() => expect(shownPasswords()).toHaveLength(1));
    const old = shownPasswords()[0];

    await user.click(within(card).getByRole("button", { name: /New password/ }));
    const dialog = await screen.findByRole("dialog", { name: "New password for github.com" });
    await user.click(within(dialog).getByRole("button", { name: "Create new password" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(shownPasswords()).toEqual([]);

    // A shown "Previous password 1" is hidden as well (the history shifted).
    await user.click(within(card).getAllByRole("button", { name: "Show" })[1]!);
    await waitFor(() => expect(shownPasswords()).toEqual([old]));
    await user.click(within(card).getByRole("button", { name: /New password/ }));
    const again = await screen.findByRole("dialog", { name: "New password for github.com" });
    await user.click(within(again).getByRole("button", { name: "Create new password" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(shownPasswords()).toEqual([]);
  });
});

describe("duplicate warning", () => {
  it("compares the trimmed username, moves focus to the warning and sends the trimmed username", async () => {
    const mock = installMock();
    const { user, dialog } = await openNewEntry();
    await user.type(within(dialog).getByLabelText("Site"), "github.com");
    await user.type(within(dialog).getByLabelText(/^Username/), "  octocat ");
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));

    const warning = within(dialog).getByText(/There is already an entry for github\.com/).closest("p")!;
    expect(document.activeElement).toBe(warning);
    expect(mock.callsTo("POST", "/api/entries/login")).toHaveLength(0);

    await user.click(within(dialog).getByRole("button", { name: "Create entry anyway" }));
    await waitFor(() => expect(mock.callsTo("POST", "/api/entries/login")).toHaveLength(1));
    expect(loginRequest(mock).body).toMatchObject({ username: "octocat" });
  });
});

describe("token import with the master passphrase", () => {
  it("repeats the import with a re-entry (master and the key file of a key file vault)", async () => {
    const mock = installMock({ keyFile: "required", initial: "unlocked" });
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Import / Export" }));
    await user.click(await screen.findByRole("menuitem", { name: "Import token…" }));
    const dialog = await screen.findByRole("dialog", { name: "Import token" });
    const token = `spm1:${"A".repeat(60)}`;
    await user.type(within(dialog).getByLabelText(/^Site/), "forum.example");
    await user.type(within(dialog).getByLabelText(/^Token/), token);
    await user.click(within(dialog).getByRole("button", { name: "Import" }));

    const master = await screen.findByRole("dialog", { name: "Master passphrase needed" });
    await user.type(within(master).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.upload(within(master).getByLabelText("Key file"), new File([`${DEV_KEY_FILE}\n`], "vault.key"));
    await user.click(within(master).getByRole("button", { name: "Add entry" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    const [call] = mock.callsTo("POST", "/api/entries/import-with-master");
    const [json, ...reEntry] = parseSecretFrame(call!.body, 4).map(text);
    expect(JSON.parse(json!)).toMatchObject({ site: "forum.example", token });
    expect(reEntry).toEqual(["\u0001", DEV_KEY_FILE, SAMPLE_MASTER]);
    expect(toasts()).toContain("Token imported.");
  });
});

describe("notes moved by the update to format 7", () => {
  it("are fetched only when the user asks to see them", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(await screen.findByRole("button", { name: "Show details for router admin" }));
    const card = document.getElementById(screen.getByText("router admin", { selector: ".entry-site" }).closest("li")!.id)!;
    expect(within(card).getByText(/Moved into a hidden field by the update to format 7/)).toBeTruthy();
    expect(mock.calls.filter((c) => c.url.endsWith("/notes"))).toHaveLength(0);

    await user.click(within(card).getByRole("button", { name: "Show notes of router admin" }));
    expect(await within(card).findByText(/Factory reset: hold the button for 30 s\./)).toBeTruthy();
    expect(mock.calls.filter((c) => c.method === "POST" && /^\/api\/entries\/.+\/notes$/.test(c.url))).toHaveLength(1);

    await user.click(within(card).getByRole("button", { name: "Hide notes of router admin" }));
    expect(within(card).queryByText(/Factory reset/)).toBeNull();
  });

  it("are not shown for an entry without them", async () => {
    installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(await screen.findByRole("button", { name: "Show details for github.com" }));
    expect(screen.queryByRole("button", { name: /Show notes of/ })).toBeNull();
  });
});
