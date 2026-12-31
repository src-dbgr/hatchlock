// @vitest-environment jsdom
import { act, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SYNC_POLL_MS } from "../components/BrowserRequests";
import { installMock, renderApp, waitForVault } from "./harness";

const SYNCED = { state: "SYNCED", problem: null, complete: "2026-12-31T10:00:00Z", waiting: false } as const;

/** The list while the folder sync changes the vault in the background (docs/concepts/folder-sync.md 9.1). */
describe("folder sync in the background", () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  const pass = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

  it("loads the list again after a merge, and only then", async () => {
    const mock = installMock();
    mock.server.sync = SYNCED;
    renderApp();
    await waitForVault();
    await screen.findByText("github.com");
    const loads = () => mock.callsTo("GET", "/api/entries").length;
    const before = loads();
    await pass(2 * SYNC_POLL_MS + 100);
    expect(loads()).toBe(before);

    const vault = mock.server.dir.current;
    vault.remove(vault.list().find((e) => e.site === "github.com")!.id);
    mock.server.merges++;
    await pass(SYNC_POLL_MS + 100);
    await waitFor(() => expect(screen.queryByText("github.com")).toBeNull());
    expect(loads()).toBe(before + 1);
  });

  it("asks for nothing on its own without sync", async () => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    const before = mock.callsTo("GET", "/api/state").length;
    await pass(3 * SYNC_POLL_MS);
    expect(mock.callsTo("GET", "/api/state")).toHaveLength(before);
  });

  it("does not let a list from before an edit replace it", async () => {
    const mock = installMock();
    mock.server.sync = SYNCED;
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderApp();
    await waitForVault();
    const star = await screen.findByRole("button", { name: "Favourite: github.com" });
    const old = JSON.stringify(mock.server.dir.current.list());
    let answer: (r: Response) => void = () => undefined;
    let held = false;
    mock.overrides.push((method, url) => {
      if (method !== "GET" || url !== "/api/entries" || held) return null;
      held = true;
      return new Promise<Response>((resolve) => (answer = resolve));
    });
    mock.server.merges++;
    await pass(SYNC_POLL_MS + 100);
    await waitFor(() => expect(held).toBe(true));
    const pressed = star.getAttribute("aria-pressed");
    await user.click(star);
    await waitFor(() => expect(star.getAttribute("aria-pressed")).not.toBe(pressed));
    answer(new Response(old, { status: 200, headers: { "Content-Type": "application/json" } }));
    await pass(100);
    expect(star.isConnected).toBe(true);
    expect(star.getAttribute("aria-pressed")).toBe(pressed === "true" ? "false" : "true");
  });

  it("does not bring a restored entry back into the trash", async () => {
    const mock = installMock();
    mock.server.sync = SYNCED;
    const vault = mock.server.dir.current;
    vault.moveToTrash(vault.list().find((e) => e.site === "github.com")!.id);
    const old = JSON.stringify(vault.trash());
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderApp();
    await waitForVault();
    await user.click(await screen.findByRole("button", { name: /Trash/ }));
    const restore = await screen.findByRole("button", { name: "Restore github.com" });
    let answer: (r: Response) => void = () => undefined;
    let held = false;
    mock.overrides.push((method, url) => {
      if (method !== "GET" || url !== "/api/trash" || held) return null;
      held = true;
      return new Promise<Response>((resolve) => (answer = resolve));
    });
    mock.server.merges++;
    await pass(SYNC_POLL_MS + 100);
    await waitFor(() => expect(held).toBe(true));
    await user.click(restore);
    await waitFor(() => expect(screen.queryByRole("button", { name: "Restore github.com" })).toBeNull());
    answer(new Response(old, { status: 200, headers: { "Content-Type": "application/json" } }));
    await pass(100);
    expect(screen.queryByRole("button", { name: "Restore github.com" })).toBeNull();
  });

  it("shows the lock screen when the vault was locked elsewhere", async () => {
    const mock = installMock();
    mock.server.sync = SYNCED;
    renderApp();
    await waitForVault();
    await screen.findByText("github.com");
    mock.server.dir.current.lock();
    await pass(SYNC_POLL_MS + 100);
    await screen.findByRole("button", { name: "Unlock" });
    expect(screen.queryByText("github.com")).toBeNull();
  });
});
