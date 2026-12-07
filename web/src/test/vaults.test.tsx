// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { installMock, renderApp, text, toasts, waitForVault } from "./harness";

const jsonError = (status: number, error: string, reason: string) =>
  new Response(JSON.stringify({ error, reason }), { status, headers: { "Content-Type": "application/json" } });

describe("CSV import", () => {
  it("previews without storing, then imports and reloads the list", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /Import/ }));
    await user.click(await screen.findByRole("menuitem", { name: "Import from a file…" }));
    const dialog = await screen.findByRole("dialog", { name: "Import from a file" });
    const csv = "name,url,username,password\nforum,https://forum.example,me,pw1\ngithub.com,https://github.com,octocat,pw2\n";
    await user.upload(within(dialog).getByLabelText("File to import"), new File([csv], "export.csv", { type: "text/csv" }));

    await within(dialog).findByText("Chrome");
    expect(within(dialog).getByText(/2 entries found · 1 already in the vault/)).toBeTruthy();
    expect(mock.callsTo("POST", "/api/import/csv")[0]!.url).toBe("/api/import/csv?mode=preview&duplicates=skip");
    expect(screen.queryByText("forum")).toBeTruthy(); // in the preview list only
    const before = mock.callsTo("GET", "/api/entries").length;

    await user.click(within(dialog).getByRole("button", { name: "Import 1 entry" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const importCall = mock.callsTo("POST", "/api/import/csv")[1]!;
    expect(importCall.url).toBe("/api/import/csv?mode=import&duplicates=skip");
    expect(text(importCall.body)).toBe(csv);
    expect(mock.callsTo("GET", "/api/entries").length).toBe(before + 1);
    expect(await screen.findByText("forum")).toBeTruthy();
  });
});

describe("vault management", () => {
  it("after a failed rename re-reads state and vault list (the server locked the vault meanwhile)", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    mock.overrides.push((method, url) => {
      if (method !== "POST" || url !== "/api/vaults/rename") return null;
      mock.server.dir.current.lock(); // e.g. locked before the rename failed
      return jsonError(409, "vault job is in use by another instance", "VAULT_IN_USE");
    });

    await user.click(screen.getByRole("button", { name: /Switch vault/ }));
    await user.click(await screen.findByRole("menuitem", { name: /Manage vaults/ }));
    const dialog = await screen.findByRole("dialog", { name: "Manage vaults" });
    await user.click(await within(dialog).findByRole("button", { name: "Rename vault" }));
    const input = within(dialog).getByLabelText("New name");
    await user.clear(input);
    await user.type(input, "job");
    const stateCalls = mock.callsTo("GET", "/api/state").length;
    const listCalls = mock.callsTo("GET", "/api/vaults").length;
    await user.click(within(dialog).getByRole("button", { name: "Rename" }));

    await screen.findByRole("heading", { name: /Unlock/ });
    expect(toasts()).toContain("vault is open in another instance (browser app or command line).");
    expect(mock.callsTo("GET", "/api/state").length).toBeGreaterThan(stateCalls);
    expect(mock.callsTo("GET", "/api/vaults").length).toBeGreaterThan(listCalls);
  });

  it("switching vaults asks first, and a failure re-reads the state", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /Switch vault/ }));
    await user.click(await screen.findByRole("menuitemradio", { name: "busy" }));
    const confirm = await screen.findByRole("dialog", { name: "Switch to busy?" });
    const stateCalls = mock.callsTo("GET", "/api/state").length;
    await user.click(within(confirm).getByRole("button", { name: "Switch" }));
    await waitFor(() => expect(toasts()).toContain("busy is open in another instance (browser app or command line)."));
    await waitFor(() => expect(mock.callsTo("GET", "/api/state").length).toBeGreaterThan(stateCalls));
    expect(screen.getByRole("heading", { name: /Passwords/ })).toBeTruthy();
  });
});

describe("vault management: unfinished transaction", () => {
  it("shows the server's message for 409 UNFINISHED_TRANSACTION on delete", async () => {
    installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /Switch vault/ }));
    await user.click(await screen.findByRole("menuitem", { name: /Manage vaults/ }));
    const dialog = await screen.findByRole("dialog", { name: "Manage vaults" });
    await user.click(await within(dialog).findByRole("button", { name: "Delete unfinished" }));
    await user.type(within(dialog).getByLabelText(/Type/), "unfinished");
    await user.click(within(dialog).getByRole("button", { name: /Delete vault/ }));
    await waitFor(() => expect(toasts()).toContain("vault unfinished has an unfinished transaction – open it once first"));
  });
});

describe("mock server", () => {
  it("answers a JSON null body with 400, like the server", async () => {
    const mock = installMock();
    const res = await mock.server.handle({
      method: "POST",
      url: "/api/vaults/open",
      headers: { authorization: "Bearer test-token", "content-type": "application/json" },
      body: Buffer.from("null"),
    });
    expect(res.status).toBe(400);
  });
});
