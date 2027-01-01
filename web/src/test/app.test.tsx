// @vitest-environment jsdom
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { pageProof } from "../lib/instanceProof";
import { RETRY_DELAY_MS } from "../lib/stopped";
import { TOKEN_KEY } from "../lib/token";
import { installMock, renderApp, SAMPLE_MASTER, waitForVault, startedUp } from "./harness";

describe("session token", () => {
  it("adopts a new #token from a second start (hashchange), strips it and reloads", async () => {
    const mock = installMock();
    renderApp("stale-token");
    // the server does not know this token, so it cannot prove itself: the tab sends it nothing
    await screen.findByRole("heading", { name: "Hatchlock has stopped" });
    expect(mock.calls).toEqual([]);
    expect(mock.proofs).toHaveLength(1);

    act(() => {
      window.location.hash = "#token=test-token";
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    });
    await waitForVault();
    expect(window.location.hash).toBe("");
    expect(window.sessionStorage.getItem(TOKEN_KEY)).toBe("test-token");
  });

  it("begins anew in a tab that had stopped, also with the same #token", async () => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    await startedUp(mock);
    let stopping = true;
    mock.overrides.push((method, url) =>
      stopping && method === "GET" && url === "/api/state" ? new Response(JSON.stringify({ error: "Shutting down" }), { status: 503 }) : null);
    act(() => void window.dispatchEvent(new Event("focus")));
    await screen.findByRole("heading", { name: "The app has stopped" });
    expect(window.sessionStorage.getItem(TOKEN_KEY)).toBeNull();
    stopping = false;
    window.location.hash = "#token=test-token";
    await waitForVault();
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
    await screen.findByText("github.com"); // loaded before the clock moves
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

    expect(mock.server.pings).toBe(0); // nobody was active yet
    fireEvent.mouseMove(window);
    await waitFor(() => expect(mock.server.pings).toBe(1)); // loading the page did not count, so at once
    fireEvent.mouseMove(window);
    expect(mock.callsTo("POST", "/api/ping")).toHaveLength(1);

    now += 61_000;
    fireEvent.keyDown(window, { key: "a" });
    fireEvent.scroll(window);
    await waitFor(() => expect(mock.server.pings).toBe(2));
    fireEvent.click(document.body);
    expect(mock.callsTo("POST", "/api/ping")).toHaveLength(2);

    now += 61_000;
    const visibility = vi.spyOn(document, "visibilityState", "get").mockReturnValue("hidden");
    fireEvent.mouseMove(window);
    expect(mock.callsTo("POST", "/api/ping")).toHaveLength(2);
    visibility.mockReturnValue("visible");
    fireEvent.input(document.body);
    await waitFor(() => expect(mock.server.pings).toBe(3));
  });

  it("pings again soon after one that failed", async () => {
    const mock = installMock();
    let now = 1_000_000;
    vi.spyOn(Date, "now").mockImplementation(() => now);
    renderApp();
    await waitForVault();
    await screen.findByText("github.com");
    mock.overrides.push((method, url) =>
      method === "POST" && url === "/api/ping" && mock.callsTo("POST", "/api/ping").length === 1
        ? new Response(JSON.stringify({ error: "x" }), { status: 500, headers: { "Content-Type": "application/json" } })
        : null,
    );
    fireEvent.mouseMove(window);
    await waitFor(() => expect(mock.callsTo("POST", "/api/ping")).toHaveLength(1));
    await waitFor(() => {
      now += 5_000;
      fireEvent.mouseMove(window);
      expect(mock.server.pings).toBe(1);
    }, { timeout: 400, interval: 50 });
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
  it("retries once after a few seconds, then forgets the token and shows the stopped screen", async () => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    await screen.findByText("github.com"); // the list is loaded: on a slow machine it asks for a proof of its own
    expect(window.sessionStorage.getItem(TOKEN_KEY)).toBe("test-token");
    await startedUp(mock);
    const calls = mock.calls.length;
    const proofs = mock.proofs.length;
    mock.server.quit = true; // no answer at all from now on
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
    await waitFor(() => expect(mock.proofs).toHaveLength(proofs + 1)); // the heartbeat's proof gets no answer
    expect(screen.getByRole("heading", { name: /Passwords/ })).toBeTruthy(); // not yet: the retry first
    await screen.findByRole("heading", { name: "Hatchlock has stopped" }, { timeout: RETRY_DELAY_MS + 3000 });
    expect(mock.proofs).toHaveLength(proofs + 2); // the request and one retry
    expect(mock.calls).toHaveLength(calls); // neither carried the token
    expect(window.sessionStorage.getItem(TOKEN_KEY)).toBeNull();
    expect(screen.queryByLabelText("Master passphrase")).toBeNull(); // no unlock form
    expect(document.body.textContent).toMatch(/Start it again from your applications/);

    act(() => {
      window.dispatchEvent(new Event("focus"));
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await new Promise((resolve) => setTimeout(resolve, 1200));
    expect(mock.calls).toHaveLength(calls); // no further retry, no reload
    expect(mock.proofs).toHaveLength(proofs + 2);
  }, RETRY_DELAY_MS + 8000);

  it("asks nothing again once the app was unmounted", async () => {
    const mock = installMock();
    const app = renderApp();
    await waitForVault();
    await screen.findByText("github.com");
    await startedUp(mock);
    const proofs = mock.proofs.length;
    mock.server.quit = true;
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
    await waitFor(() => expect(mock.proofs).toHaveLength(proofs + 1));
    await act(() => new Promise((resolve) => setTimeout(resolve, 100))); // the retry is waiting
    app.unmount();
    await new Promise((resolve) => setTimeout(resolve, RETRY_DELAY_MS + 300));
    expect(mock.proofs).toHaveLength(proofs + 1);
  }, RETRY_DELAY_MS + 8000);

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
    await screen.findByText("The connection to the app was interrupted. Try again.", {}, { timeout: RETRY_DELAY_MS + 3000 });
    expect(screen.getByRole("heading", { name: /Passwords/ })).toBeTruthy();
    expect(window.sessionStorage.getItem(TOKEN_KEY)).toBe("test-token");
  }, RETRY_DELAY_MS + 8000);

});

/**
 * A tab left open after the app stopped, while another program took its address: that program
 * cannot prove that it knows the token (lib/instanceProof), so the tab sends it nothing, neither the
 * token nor the master passphrase, and says that Hatchlock has stopped.
 */
describe("a program that took the app's address", () => {
  const squatter = async (nonce: string) =>
    new Response(JSON.stringify({ proof: await pageProof("the squatter's own token", nonce, window.location.origin) }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });

  it("never receives the master passphrase typed into the open unlock form", async () => {
    const mock = installMock({ initial: "locked" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    await startedUp(mock);
    const calls = mock.calls.length;
    mock.proof.answer = squatter; // the app stopped; something else answers at its address

    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await screen.findByRole("heading", { name: "Hatchlock has stopped" });
    expect(screen.getByText(/Something else now answers at this tab's address/)).toBeTruthy();
    expect(mock.calls).toHaveLength(calls); // no POST /api/unlock, nothing with the token
    expect(mock.callsTo("POST", "/api/unlock")).toEqual([]);
    expect(window.sessionStorage.getItem(TOKEN_KEY)).toBeNull();
    expect(screen.queryByLabelText("Master passphrase")).toBeNull();
  });

  it("is noticed when the tab comes back to the foreground, before anything is typed", async () => {
    const mock = installMock({ initial: "locked" });
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    await startedUp(mock);
    const calls = mock.calls.length;
    const proofs = mock.proofs.length;

    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
    await waitFor(() => expect(mock.proofs).toHaveLength(proofs + 1)); // the heartbeat, on the unlock screen too
    expect(screen.getByRole("heading", { name: /Unlock/ })).toBeTruthy(); // the real app proved itself

    mock.proof.answer = squatter;
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
    await screen.findByRole("heading", { name: "Hatchlock has stopped" });
    expect(mock.calls).toHaveLength(calls); // the heartbeat sends only the nonce
    expect(window.sessionStorage.getItem(TOKEN_KEY)).toBeNull();
  });

  it("an answer without a proof counts the same", async () => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    await startedUp(mock);
    const calls = mock.calls.length;
    mock.proof.answer = () => new Response("<html>a page</html>", { status: 200, headers: { "Content-Type": "text/html" } });
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
    await screen.findByRole("heading", { name: "Hatchlock has stopped" });
    expect(mock.calls).toHaveLength(calls);
  });

  it("is recognised on the retry too, and the tab leaves its address", async () => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    await startedUp(mock);
    const calls = mock.calls.length;
    const answers = [() => Promise.reject(new TypeError("Failed to fetch")), squatter]; // the app stopped, then its address was taken
    mock.proof.answer = (nonce) => answers.shift()!(nonce);
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
    await screen.findByText(/Something else now answers at this tab's address/, {}, { timeout: RETRY_DELAY_MS + 3000 });
    expect(mock.calls).toHaveLength(calls);
    expect(window.sessionStorage.getItem(TOKEN_KEY)).toBeNull();
  }, RETRY_DELAY_MS + 8000);

  it("found while a retry is waiting, stays the message shown", async () => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    mock.proof.answer = () => Promise.reject(new TypeError("Failed to fetch"));
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
    await new Promise((resolve) => setTimeout(resolve, 100)); // the retry is waiting now
    mock.proof.answer = squatter;
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
    await screen.findByText(/Something else now answers at this tab's address/);
    await new Promise((resolve) => setTimeout(resolve, RETRY_DELAY_MS + 500));
    expect(screen.getByText(/Something else now answers at this tab's address/)).toBeTruthy();
  }, RETRY_DELAY_MS + 8000);

  it("cannot make the tab say that the vault is locked, nor show its own text", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    mock.proof.answer = () => new Response(JSON.stringify({ error: "Call 555 0100" }), { status: 423, headers: { "Content-Type": "application/json" } });
    await user.click(screen.getByRole("button", { name: /^Lock/ }));
    await screen.findByText(/Something else now answers at this tab's address/);
    expect(document.body.textContent).not.toContain("555");
    expect(mock.callsTo("POST", "/api/lock")).toEqual([]);
  });

  it("is still told when the vault is locked right after it was found out", async () => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    await screen.findByText("github.com");
    mock.proof.answer = squatter;
    const button = screen.getByRole("button", { name: /^Lock/ });
    await act(async () => { // nothing is drawn before the end, so the button is still there
      fireEvent.mouseMove(window); // its ping asks for a proof
      await new Promise((resolve) => setTimeout(resolve, 100));
      fireEvent.click(button);
    });
    expect(screen.getByText(/Something else now answers at this tab's address/)).toBeTruthy();
    expect(mock.callsTo("POST", "/api/lock")).toEqual([]);
  });

  /** The answer was under way when the app stopped. */
  it.each([
    ["the state of another vault", 200],
    ["the answer that the vault is locked", 423],
  ])("is still told when %s arrives late", async (_, status) => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await startedUp(mock);
    const before = mock.callsTo("GET", "/api/state").length;
    let answer: (response: Response) => void = () => undefined;
    mock.overrides.push((method, url) => (method === "GET" && url === "/api/state" ? new Promise((resolve) => (answer = resolve)) : null));
    if (status === 200) {
      await user.click(screen.getByRole("button", { name: /Switch vault/ }));
      await user.click(await screen.findByRole("menuitemradio", { name: /work/ }));
      await user.click(await screen.findByRole("button", { name: "Switch" }));
    } else {
      act(() => void window.dispatchEvent(new Event("focus")));
    }
    await waitFor(() => expect(mock.callsTo("GET", "/api/state").length).toBe(before + 1));
    const late = answer;
    mock.proof.answer = squatter;
    act(() => void window.dispatchEvent(new Event("focus")));
    await screen.findByText(/Something else now answers at this tab's address/);
    const body = status === 200 ? { ...mock.server.dir.info(), sync: null } : { error: "Locked", state: "LOCKED" };
    await act(async () => {
      late(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    expect(screen.getByText(/Something else now answers at this tab's address/)).toBeTruthy();
  });

  it("is still told when the recovery was just cancelled", async () => {
    const mock = installMock({ initial: "locked" });
    const user = userEvent.setup();
    renderApp();
    await user.click(await screen.findByRole("button", { name: /Forgot/ }));
    await user.type(await screen.findByLabelText("Recovery code"), mock.server.dir.current.currentRecoveryCode()!);
    await user.click(screen.getByRole("button", { name: "Continue" }));
    await screen.findByRole("heading", { name: "Choose a new master passphrase" });
    let late: (response: Response) => void = () => undefined;
    mock.overrides.push((method, url) => (method === "POST" && url === "/api/lock" ? new Promise((resolve) => (late = resolve)) : null));
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(mock.callsTo("POST", "/api/lock")).toHaveLength(1));
    mock.proof.answer = squatter;
    act(() => void window.dispatchEvent(new Event("focus")));
    await screen.findByText(/Something else now answers at this tab's address/);
    await act(async () => {
      late(new Response(null, { status: 204 }));
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    expect(screen.getByText(/Something else now answers at this tab's address/)).toBeTruthy();
  });
});

describe("a lock the server does not confirm at once", () => {
  const refused = (status: number) => new Response(JSON.stringify({ error: "Busy" }), { status, headers: { "Content-Type": "application/json" } });

  it("hides the entries at once and asks again until the vault is locked", async () => {
    const mock = installMock();
    let refuse = true;
    mock.overrides.push((method, url) => (refuse && method === "POST" && url === "/api/lock" ? refused(429) : null));
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /^Lock/ }));
    await screen.findByText(/Your entries are hidden, but the app has not confirmed the lock yet/);
    expect(screen.queryByRole("heading", { name: /Passwords/ })).toBeNull();
    refuse = false;
    await screen.findByLabelText("Master passphrase", {}, { timeout: RETRY_DELAY_MS + 2000 });
    expect(mock.callsTo("POST", "/api/lock")).toHaveLength(2);
    expect(mock.server.dir.current.state).toBe("LOCKED");
  }, RETRY_DELAY_MS + 8000);

  it("waits behind a long operation without saying that the app has stopped", async () => {
    const mock = installMock();
    let busy = true; // the server gives up every request that waits for the vault, but still proves itself
    mock.overrides.push(() => {
      if (busy) throw new TypeError("Failed to fetch");
      return null;
    });
    const user = userEvent.setup();
    busy = false;
    renderApp();
    await waitForVault();
    await screen.findByText("github.com");
    busy = true;
    await user.click(screen.getByRole("button", { name: /^Lock/ }));
    await waitFor(() => expect(mock.callsTo("POST", "/api/lock")).toHaveLength(3), { timeout: 2 * RETRY_DELAY_MS + 3000 });
    expect(screen.getByText(/Your entries are hidden/)).toBeTruthy();
    expect(screen.queryByText(/connection to the app was interrupted/)).toBeNull(); // the screen says enough
    busy = false;
    await screen.findByLabelText("Master passphrase", {}, { timeout: RETRY_DELAY_MS + 2000 });
  }, 3 * RETRY_DELAY_MS + 10000);

  it("asks again after a lock that never got an answer", async () => {
    const setInterval = window.setInterval.bind(window);
    // the ticks of the time limit twenty times as fast: the lock is given up after 3 seconds
    const ticks = vi.spyOn(globalThis, "setInterval").mockImplementation(((run: () => void, ms?: number) =>
      setInterval(run, ms === 1000 ? 50 : ms)) as typeof globalThis.setInterval);
    try {
      const mock = installMock();
      let silent = true;
      mock.overrides.push((method, url, signal) => {
        if (!silent || method !== "POST" || url !== "/api/lock") return null;
        silent = false;
        return new Promise((_, reject) => signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError"))));
      });
      const user = userEvent.setup();
      renderApp();
      await waitForVault();
      await user.click(screen.getByRole("button", { name: /^Lock/ }));
      await screen.findByLabelText("Master passphrase", {}, { timeout: RETRY_DELAY_MS + 8000 });
      expect(mock.callsTo("POST", "/api/lock")).toHaveLength(2);
    } finally {
      ticks.mockRestore();
    }
  }, RETRY_DELAY_MS + 15000);

  it("does not show the entries again for a state asked for before", async () => {
    const mock = installMock();
    mock.overrides.push((method, url) => (method === "POST" && url === "/api/lock" ? refused(429) : null));
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /^Lock/ }));
    await screen.findByText(/Your entries are hidden/);
    const asked = mock.callsTo("GET", "/api/state").length;
    window.location.hash = "#token=test-token"; // a second start reads the state again: unlocked
    await waitFor(() => expect(mock.callsTo("GET", "/api/state").length).toBeGreaterThan(asked));
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(screen.getByText(/Your entries are hidden/)).toBeTruthy();
    expect(screen.queryByRole("heading", { name: /Passwords/ })).toBeNull();
  });

  it("neither hides nor ends an unlock that comes before the next try", async () => {
    const mock = installMock();
    mock.overrides.push((method, url) => (method === "POST" && url === "/api/lock" ? refused(429) : null));
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /^Lock/ }));
    await screen.findByText(/Your entries are hidden/);
    mock.server.dir.current.lock(); // locked by another tab
    window.location.hash = "#token=test-token"; // a second start finds the vault locked
    await user.type(await screen.findByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: /^Unlock/ }));
    await waitForVault();
    await new Promise((resolve) => setTimeout(resolve, RETRY_DELAY_MS + 300));
    expect(screen.getByRole("heading", { name: /Passwords/ })).toBeTruthy();
    expect(mock.callsTo("POST", "/api/lock")).toHaveLength(1);
  }, RETRY_DELAY_MS + 8000);

  it("offers to quit while the lock is not confirmed", async () => {
    const mock = installMock();
    mock.overrides.push((method, url) => (method === "POST" && url === "/api/lock" ? refused(500) : null));
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /^Lock/ }));
    await user.click(await screen.findByRole("button", { name: "Quit the app" }));
    await screen.findByText("The app has been closed");
    expect(mock.callsTo("POST", "/api/quit")).toHaveLength(1);
  });
});

describe("a second start while a request is under way", () => {
  it("does not report the given-up request as an interrupted connection", async () => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    await screen.findByText("github.com");
    let first = true;
    mock.proof.answer = async (nonce) => {
      if (first) {
        first = false;
        (mock.server as { token: string }).token = "second-token";
        window.location.hash = "#token=second-token";
        await new Promise((resolve) => setTimeout(resolve, 50)); // the new token is adopted meanwhile
      }
      return new Response(JSON.stringify({ proof: await pageProof("second-token", nonce, window.location.origin) }), { status: 200 });
    };
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
    await waitFor(() => expect(window.sessionStorage.getItem(TOKEN_KEY)).toBe("second-token"));
    await new Promise((resolve) => setTimeout(resolve, RETRY_DELAY_MS + 500));
    expect(screen.queryByText(/connection to the app was interrupted/)).toBeNull();
    expect(screen.getByRole("heading", { name: /Passwords/ })).toBeTruthy();
  }, RETRY_DELAY_MS + 8000);
});

/** A request of this session stays without an answer; then a second start hands over a new token. */
async function secondStart(mock: ReturnType<typeof installMock>, method: string, path: string, ask: () => unknown, token = "second-token") {
  let answer: (response: Response) => void = () => undefined;
  let fail: (reason: unknown) => void = () => undefined;
  let held = false;
  mock.overrides.push((m, url, signal) => {
    if (held || m !== method || url !== path) return null;
    held = true;
    return new Promise((resolve, reject) => {
      answer = resolve;
      fail = reject;
      signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
    });
  });
  await ask();
  await waitFor(() => expect(held).toBe(true));
  const states = mock.callsTo("GET", "/api/state").length;
  (mock.server as { token: string }).token = token;
  window.location.hash = `#token=${token}`;
  await waitFor(() => expect(mock.callsTo("GET", "/api/state").length).toBeGreaterThan(states));
  await act(async () => void (await new Promise((resolve) => setTimeout(resolve, 50))));
  const late = async (send: () => void) => {
    await act(async () => {
      send();
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
  };
  return {
    answers: (response: Response) => late(() => answer(response)),
    fails: () => late(() => fail(new TypeError("Failed to fetch"))),
  };
}

const answer = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

describe("an answer to a request of an earlier session", () => {
  const focus = () => act(() => void window.dispatchEvent(new Event("focus")));

  it.each([
    ["that the vault is locked", 423, { error: "Locked", state: "LOCKED" }],
    ["that the token is wrong", 403, { error: "Forbidden" }],
    ["that the app shuts down", 503, { error: "Shutting down" }],
  ])("%s changes nothing", async (_, status, body) => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    await startedUp(mock);
    const late = await secondStart(mock, "GET", "/api/state", focus);
    await late.answers(answer(status, body));
    expect(screen.getByRole("heading", { name: /Passwords/ })).toBeTruthy();
  });

  it("does not bring back the state of then", async () => {
    const mock = installMock({ initial: "locked" }); // the app that was started again is locked
    const then = { ...mock.server.dir.info(), sync: null, state: "UNLOCKED" };
    const late = await secondStart(mock, "GET", "/api/state", renderApp);
    await screen.findByLabelText("Master passphrase");
    await late.answers(answer(200, { ...then, vault: { ...then.vault, name: "another" } }));
    expect(screen.getByLabelText("Master passphrase")).toBeTruthy();
    expect(document.title).not.toContain("another");
    expect(screen.queryByText(/inactive for/)).toBeNull(); // the vault screen was there, until its first request failed
    expect(mock.callsTo("GET", "/api/entries")).toHaveLength(0);
  });

  it("neither shows the vault of then when the tab comes back to the front", async () => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    await startedUp(mock);
    const then = { ...mock.server.dir.info(), sync: null };
    const late = await secondStart(mock, "GET", "/api/state", focus);
    await late.answers(answer(200, { ...then, vault: { ...then.vault, name: "another" } }));
    expect(document.title).not.toContain("another");
  });

  it("neither shows the vault of then after an action that reads the state again", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await startedUp(mock);
    const then = { ...mock.server.dir.info(), sync: null };
    const late = await secondStart(mock, "GET", "/api/state", async () => {
      await user.click(screen.getByRole("button", { name: "Browsers" }));
      const hosts = await within(await screen.findByRole("dialog", { name: "Browsers" })).findByRole("region", { name: "Browser connection" });
      await user.click(within(hosts).getByRole("button", { name: "Set up browsers" }));
    });
    await late.answers(answer(200, { ...then, vault: { ...then.vault, name: "another" } }));
    expect(document.title).not.toContain("another");
  });

  it.each([
    [400, { error: "Refused then", reason: "UNKNOWN_THEN" }],
    [404, { error: "Refused then" }],
    [409, { error: "Refused then", reason: "VAULT_READ_ONLY" }],
    [409, { error: "Refused then", reason: "ENTRY_CHANGED" }],
  ])("does not show its text in the dialog that is open: %s %o", async (status, body) => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await screen.findByText("github.com");
    let dialog!: HTMLElement;
    const late = await secondStart(mock, "POST", "/api/entries/login", async () => {
      await user.click(screen.getAllByRole("button", { name: /New entry/ })[0]!);
      dialog = await screen.findByRole("dialog", { name: "New entry" });
      await user.type(within(dialog).getByLabelText("Site"), "example.com");
      await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    });
    await late.answers(answer(status, body));
    expect(dialog.isConnected).toBe(true);
    expect(within(dialog).queryAllByRole("alert").map((alert) => alert.textContent).join("")).toBe("");
    await user.click(within(dialog).getByRole("button", { name: "Create entry" })); // it may simply be sent again
    await waitFor(() => expect(dialog.isConnected).toBe(false));
  });

  it("does not leave the list empty: it is asked for again", async () => {
    const mock = installMock();
    const late = await secondStart(mock, "GET", "/api/entries", renderApp);
    await late.answers(answer(423, { error: "Locked", state: "LOCKED" }));
    await screen.findByText("github.com");
    expect(mock.callsTo("GET", "/api/entries")).toHaveLength(2);
  });

  it("does not leave the trash empty: it is asked for again", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    const vault = mock.server.dir.current;
    vault.moveToTrash(vault.list().find((e) => e.site === "github.com")!.id);
    renderApp();
    await waitForVault();
    await startedUp(mock);
    const late = await secondStart(mock, "GET", "/api/trash", () => user.click(screen.getByRole("button", { name: /Trash/ })));
    await late.answers(answer(423, { error: "Locked", state: "LOCKED" }));
    await screen.findByText("github.com");
    expect(mock.callsTo("GET", "/api/trash")).toHaveLength(2);
  });

  it("does not leave the list of the vaults empty: it is asked for again", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await startedUp(mock);
    await user.click(screen.getByRole("button", { name: /Switch vault/ }));
    const entry = await screen.findByRole("menuitem", { name: /Manage vaults/ });
    await waitFor(() => expect(mock.callsTo("GET", "/api/vaults")).toHaveLength(1)); // the menu's own
    const late = await secondStart(mock, "GET", "/api/vaults", () => user.click(entry));
    await late.answers(answer(423, { error: "Locked", state: "LOCKED" }));
    const dialog = await screen.findByRole("dialog", { name: "Manage vaults" });
    await waitFor(() => expect(mock.callsTo("GET", "/api/vaults").length).toBe(3));
    await within(dialog).findByRole("button", { name: "Rename vault" });
  });

  it("does not say that the passphrase typed now is wrong", async () => {
    const mock = installMock({ initial: "locked" });
    const user = userEvent.setup();
    renderApp();
    const late = await secondStart(mock, "POST", "/api/unlock", async () => {
      await user.type(await screen.findByLabelText("Master passphrase"), SAMPLE_MASTER);
      await user.click(screen.getByRole("button", { name: /^Unlock/ }));
    });
    await late.answers(answer(401, { error: "Wrong master passphrase", reason: "WRONG_MASTER" }));
    expect(screen.queryByText(/[Ww]rong master passphrase/)).toBeNull();
    expect(screen.getByLabelText("Master passphrase")).toBeTruthy();
  });

  it("does not say that the app was closed", async () => {
    for (const lost of [false, true]) {
      const mock = installMock({ initial: "locked" });
      const user = userEvent.setup();
      const app = renderApp();
      await screen.findByRole("heading", { name: /Unlock/ });
      const late = await secondStart(mock, "POST", "/api/quit", async () => {
        await user.click(screen.getByRole("button", { name: /Quit the app/ }));
        await user.click(within(await screen.findByRole("dialog", { name: "Quit the app?" })).getByRole("button", { name: "Quit" }));
      });
      if (lost) await late.fails();
      else await late.answers(new Response(null, { status: 204 }));
      expect(screen.queryByText("The app has been closed")).toBeNull();
      expect(window.sessionStorage.getItem(TOKEN_KEY)).toBe("second-token");
      app.unmount();
    }
  });

  it("counts as ever if the running app handed over the same token again", async () => {
    const mock = installMock({ initial: "locked" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    const quit = async () => {
      await user.click(screen.getByRole("button", { name: /Quit the app/ }));
      await user.click(within(await screen.findByRole("dialog", { name: "Quit the app?" })).getByRole("button", { name: "Quit" }));
    };
    const late = await secondStart(mock, "POST", "/api/quit", quit, "test-token");
    await late.answers(new Response(null, { status: 204 }));
    expect(screen.getByText("The app has been closed")).toBeTruthy();
    expect(window.sessionStorage.getItem(TOKEN_KEY)).toBeNull();
  });

  it.each(["answers", "is locked", "is lost", "never comes"])("does not count as the lock of this one, which is asked for again: %s", async (how) => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    const late = await secondStart(mock, "POST", "/api/lock", () => user.click(screen.getByRole("button", { name: /^Lock/ })));
    // the app that answers is not the one that runs now
    if (how === "is lost") await late.fails();
    else if (how !== "never comes") await late.answers(how === "answers" ? new Response(null, { status: 204 }) : answer(423, { error: "Locked", state: "LOCKED" }));
    await screen.findByLabelText("Master passphrase", {}, { timeout: 4000 }); // without an answer: with the next tick
    expect(mock.callsTo("POST", "/api/lock")).toHaveLength(2);
    expect(mock.server.dir.info().state).toBe("LOCKED");
  });
});

describe("quit without an answer", () => {
  it("says that the app was closed only if the request went out", async () => {
    const mock = installMock({ initial: "locked" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    mock.overrides.push((method, url) => {
      if (method === "POST" && url === "/api/quit") throw new TypeError("Failed to fetch"); // stopped before it answered
      return null;
    });
    await user.click(screen.getByRole("button", { name: /Quit the app/ }));
    await user.click(within(await screen.findByRole("dialog", { name: "Quit the app?" })).getByRole("button", { name: "Quit" }));
    await screen.findByRole("heading", { name: "The app has been closed" });
  });

  it("does not when the app gave no proof before it", async () => {
    const mock = installMock({ initial: "locked" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    mock.server.quit = true;
    await user.click(screen.getByRole("button", { name: /Quit the app/ }));
    await user.click(within(await screen.findByRole("dialog", { name: "Quit the app?" })).getByRole("button", { name: "Quit" }));
    await screen.findByRole("heading", { name: "Hatchlock has stopped" }, { timeout: RETRY_DELAY_MS + 3000 });
    expect(screen.queryByText(/The app has been closed/)).toBeNull();
    expect(mock.callsTo("POST", "/api/quit")).toEqual([]);
  }, RETRY_DELAY_MS + 8000);
});
