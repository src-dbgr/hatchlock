// @vitest-environment jsdom
import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { TOKEN_KEY } from "../lib/token";
import { installMock, renderApp, waitForVault } from "./harness";

describe("session token", () => {
  it("adopts a new #token from a second start (hashchange), strips it and reloads", async () => {
    installMock();
    renderApp("stale-token");
    await screen.findByRole("heading", { name: "This tab is no longer connected" });
    expect(screen.getByText(/Start the app again/)).toBeTruthy();

    act(() => {
      window.location.hash = "#token=test-token";
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    });
    await waitForVault();
    expect(window.location.hash).toBe("");
    expect(window.sessionStorage.getItem(TOKEN_KEY)).toBe("test-token");
  });

  it("explains how to get a session without command line hints", async () => {
    installMock();
    renderApp("");
    await screen.findByRole("heading", { name: "Start the app to open your vault" });
    expect(document.body.textContent).not.toMatch(/run\.sh|java -jar|mvn|command line/);
  });
});

describe("lock on wake", () => {
  it("asks the server when the tab becomes visible again and shows the lock screen if it locked meanwhile", async () => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    const visibility = vi.spyOn(document, "visibilityState", "get").mockReturnValue("hidden");
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
    expect(mock.callsTo("GET", "/api/state")).toHaveLength(1); // the first load only: a hidden tab asks nothing

    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
    visibility.mockReturnValue("visible");
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await waitFor(() => expect(mock.callsTo("GET", "/api/state")).toHaveLength(2));
    expect(screen.getByRole("heading", { name: /Passwords/ })).toBeTruthy(); // still unlocked: nothing changes

    mock.server.dir.current.lock(); // the server locked on wake
    act(() => {
      window.dispatchEvent(new Event("pageshow"));
    });
    await screen.findByRole("heading", { name: /Unlock/ });
    expect(screen.getByText("Locked while this tab was in the background")).toBeTruthy();
    expect(mock.callsTo("GET", "/api/state")).toHaveLength(3);
    expect(mock.callsTo("GET", "/api/entries")).toHaveLength(1); // no request was needed to notice
  });
});

describe("lock on wake, tab visible all along", () => {
  it("asks the server when the window gets the focus again", async () => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    const before = mock.callsTo("GET", "/api/state").length;
    mock.server.dir.current.lock();
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
    await screen.findByRole("heading", { name: /Unlock/ });
    expect(mock.callsTo("GET", "/api/state")).toHaveLength(before + 1);
  });

  it("asking for the state does not keep the vault unlocked", async () => {
    let now = 1_000_000;
    const mock = installMock({ now: () => now, idleLockSeconds: 60 });
    renderApp();
    await waitForVault();
    await screen.findByText("github.com"); // the list request is activity: done before the clock moves
    for (let i = 0; i < 3; i++) {
      now += 25_000;
      // Wait for this focus's own request, not just any: the start-up may ask for the state more than once.
      const before = mock.callsTo("GET", "/api/state").length;
      act(() => {
        window.dispatchEvent(new Event("focus"));
      });
      await waitFor(() => expect(mock.callsTo("GET", "/api/state").length).toBeGreaterThan(before));
    }
    expect(mock.server.dir.current.info().state).toBe("LOCKED"); // 75 s without activity
  });
});

describe("keep-alive", () => {
  it("pings at most once a minute while the user is active, never while hidden", async () => {
    const mock = installMock();
    let now = 1_000_000;
    vi.spyOn(Date, "now").mockImplementation(() => now);
    renderApp();
    await waitForVault();
    await screen.findByText("github.com"); // settled: the list was loaded before the clock moves

    fireEvent.mouseMove(window);
    expect(mock.server.pings).toBe(0); // the unlock/list requests count as activity already

    now += 61_000;
    fireEvent.keyDown(window, { key: "a" });
    fireEvent.scroll(window);
    await waitFor(() => expect(mock.server.pings).toBe(1));
    fireEvent.click(document.body);
    expect(mock.callsTo("POST", "/api/ping")).toHaveLength(1);

    now += 61_000;
    const visibility = vi.spyOn(document, "visibilityState", "get").mockReturnValue("hidden");
    fireEvent.mouseMove(window);
    expect(mock.callsTo("POST", "/api/ping")).toHaveLength(1);
    visibility.mockReturnValue("visible");
    fireEvent.input(document.body);
    await waitFor(() => expect(mock.server.pings).toBe(2));
  });

  it("a ping answered with 423 shows the lock screen", async () => {
    const mock = installMock();
    let now = 1_000_000;
    vi.spyOn(Date, "now").mockImplementation(() => now);
    renderApp();
    await waitForVault();
    mock.server.dir.current.lock();
    mock.overrides.push((method, url) =>
      method === "POST" && url === "/api/ping"
        ? new Response(JSON.stringify({ error: "vault is locked" }), { status: 423, headers: { "Content-Type": "application/json" } })
        : null,
    );
    now += 61_000;
    fireEvent.mouseMove(window);
    await screen.findByRole("heading", { name: /Unlock/ });
  });
});

describe("the tab after the app is gone", () => {
  it("retries once after about a second, then forgets the token and shows the stopped screen", async () => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    expect(window.sessionStorage.getItem(TOKEN_KEY)).toBe("test-token");
    const before = mock.callsTo("GET", "/api/state").length;
    mock.server.quit = true; // no answer at all from now on
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
    await waitFor(() => expect(mock.callsTo("GET", "/api/state")).toHaveLength(before + 1));
    expect(screen.getByRole("heading", { name: /Passwords/ })).toBeTruthy(); // not yet: the retry first
    await screen.findByRole("heading", { name: "Hatchlock has stopped" }, { timeout: 3000 });
    expect(mock.callsTo("GET", "/api/state")).toHaveLength(before + 2); // the request and one retry
    expect(window.sessionStorage.getItem(TOKEN_KEY)).toBeNull();
    expect(screen.queryByLabelText("Master passphrase")).toBeNull(); // no unlock form
    expect(document.body.textContent).toMatch(/Start it again from your applications/);

    const calls = mock.calls.length;
    act(() => {
      window.dispatchEvent(new Event("focus"));
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await new Promise((resolve) => setTimeout(resolve, 1200));
    expect(mock.calls).toHaveLength(calls); // no further retry, no reload
  });

  it("keeps the tab when the retry gets an answer (a transient failure)", async () => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    let failures = 1;
    mock.overrides.push(() => {
      if (failures > 0) {
        failures--;
        throw new TypeError("Failed to fetch");
      }
      return null;
    });
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
    await screen.findByText("The connection to the app was interrupted. Try again.", {}, { timeout: 3000 });
    expect(screen.getByRole("heading", { name: /Passwords/ })).toBeTruthy();
    expect(window.sessionStorage.getItem(TOKEN_KEY)).toBe("test-token");
  });
});
