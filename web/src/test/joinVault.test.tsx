// @vitest-environment jsdom
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { JOIN_POLL_MS } from "../components/JoinVaultDialog";
import { setLanguage } from "../i18n";
import { parseSecretFrame } from "../lib/secretFrame";
import { error } from "../../mock/server.ts";
import { axeViolations } from "./axe";
import { DEV_KEY_FILE, escape, formError, installMock, renderApp, SAMPLE_MASTER, text, toasts, waitForVault } from "./harness";

/** Not the fake one. */
const realTimeout = globalThis.setTimeout;
vi.setConfig({ testTimeout: 20_000 });

const CHOICE = {
  epoch: "e1", file: "3f9c01ab.hlsync", device: "iMac", publishedAt: "2026-12-14T10:02:00Z", needsKeyFile: false,
  recoveryCode: { exists: true, sequence: 2, created: null }, slots: [], removed: false, others: { e2: "FORMER" },
};

const error429 = () => new Response("{\"error\":\"Too many requests\"}", { status: 429 });
const refusal = (problem: string) => error(409, "The folder sync cannot be set up", "SYNC_SETUP_REFUSED", { problem });

describe("adding a synced vault to this computer", () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
  });
  afterEach(async () => {
    vi.useRealTimers();
    await act(() => setLanguage("en"));
  });

  type Mock = ReturnType<typeof installMock>;

  /** Lets time pass until `check` holds, however slow the machine is; then what `check` returned. */
  async function eventually<T>(check: () => T): Promise<T> {
    for (let step = 0; ; step++) {
      try {
        return check();
      } catch (err) {
        if (step === 200) throw err;
      }
      await new Promise((resolve) => realTimeout(resolve, 20)); // the page proof before each request takes real time
      await act(() => vi.advanceTimersByTimeAsync(JOIN_POLL_MS / 4));
    }
  }

  async function openJoin() {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderApp();
    await user.click(await screen.findByRole("button", { name: /^Vault: / }));
    await user.click(await screen.findByRole("menuitem", { name: "Add a synced vault…" }));
    return { user, dialog: await screen.findByRole("dialog", { name: "Add a synced vault" }) };
  }

  async function filled() {
    const { user, dialog } = await openJoin();
    await user.type(within(dialog).getByLabelText("The vault’s folder"), "/home/me/Dropbox/family");
    await user.type(within(dialog).getByLabelText("Name of the vault on this computer"), "family");
    await user.type(within(dialog).getByLabelText("Name of this computer"), "PC");
    await user.type(within(dialog).getByLabelText("Master passphrase of that vault"), SAMPLE_MASTER);
    return { user, dialog, submit: () => user.click(within(dialog).getByRole("button", { name: "Add vault" })) };
  }

  const frames = (mock: Mock) => mock.callsTo("POST", "/api/sync/join").map((c) => parseSecretFrame(c.body, 7).map(text));

  it("opens the new vault and says from which state it started", async () => {
    const mock = installMock();
    const { dialog, submit, user } = await filled();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    await user.upload(within(dialog).getByLabelText(/^Key file/), new File([DEV_KEY_FILE], "family.key"));
    await submit();
    await screen.findByRole("button", { name: /^Vault: family/ });
    await waitForVault();
    expect(frames(mock)).toEqual([["family", "/home/me/Dropbox/family", "", "", "PC", DEV_KEY_FILE.trim(), SAMPLE_MASTER]]);
    expect(toasts().join()).toMatch(/as iMac had it on Dec 14, 2026/);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("asks for what is missing before it sends anything", async () => {
    const mock = installMock();
    const { user, dialog } = await openJoin();
    const submit = within(dialog).getByRole("button", { name: "Add vault" });
    await user.click(submit);
    expect(formError()).toBe("Enter the vault’s folder.");
    await user.type(within(dialog).getByLabelText("The vault’s folder"), "/x");
    await user.type(within(dialog).getByLabelText("Name of the vault on this computer"), "work");
    await user.click(submit);
    expect(formError()).toMatch(/already/);
    expect(mock.callsTo("POST", "/api/sync/join")).toHaveLength(0);
  });

  it("keeps the user out of the present vault until the outcome is known", async () => {
    const mock = installMock();
    mock.server.joinAnswers = ["RUNNING", "RUNNING"];
    const { dialog, submit } = await filled();
    await submit();
    await within(dialog).findByText(/This can take a while/);
    await waitFor(() => expect(document.activeElement).toBe(within(dialog).getByRole("button", { name: "Cancel and lock" })));
    escape(dialog);
    expect(screen.getByRole("dialog")).toBe(dialog);
    expect(within(dialog).getByRole<HTMLButtonElement>("button", { name: "Close dialog" }).disabled).toBe(true);
    for (const asked of [1, 2]) {
      await eventually(() => expect(mock.callsTo("GET", "/api/sync/join")).toHaveLength(asked + 1)); // one at the start of the page
    }
    await screen.findByRole("button", { name: /^Vault: family/ });
  });

  it("goes on waiting when a request gets no answer", async () => {
    const mock = installMock();
    let lost = 0;
    mock.overrides.push((method, url) => {
      if (url !== "/api/sync/join" || (method === "GET" && mock.callsTo("POST", url).length === 0) || lost >= 2) return null;
      lost++;
      if (lost === 1) throw new TypeError("Failed to fetch"); // the answer to the POST
      return error429();
    });
    const { dialog, submit } = await filled();
    await submit();
    await eventually(() => expect(lost).toBe(2));
    escape(dialog);
    expect(screen.getByRole("dialog")).toBe(dialog);
    expect(within(dialog).getByRole("button", { name: "Cancel and lock" })).toBeTruthy();
    mock.server.joinAnswers = [];
    mock.server.joinName = "family";
    await eventually(() => screen.getByRole("button", { name: /^Vault: family/ }));
    expect(mock.callsTo("POST", "/api/sync/join")).toHaveLength(1);
  });

  it("does not show the present vault while the lock of a cancelled join is not confirmed", async () => {
    const mock = installMock();
    mock.server.joinAnswers = Array.from({ length: 50 }, () => "RUNNING" as const);
    const { user, dialog, submit } = await filled();
    await submit();
    let refused = 0;
    mock.overrides.push((method, url) => (method === "POST" && url === "/api/lock" && refused++ < 1 ? error429() : null));
    await user.click(await within(dialog).findByRole("button", { name: "Cancel and lock" }));
    await waitFor(() => expect(refused).toBe(1));
    expect(screen.queryByText("github.com")).toBeNull();
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    await screen.findByRole("button", { name: "Unlock" });
    expect(screen.queryByText("github.com")).toBeNull();
  });

  it("waits again after a reload of the page", async () => {
    const mock = installMock();
    mock.server.joinName = "family";
    mock.server.joinAnswers = ["RUNNING", "RUNNING"];
    renderApp();
    const dialog = await screen.findByRole("dialog", { name: "Add a synced vault" });
    escape(dialog);
    expect(screen.getByRole("dialog")).toBe(dialog);
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    for (const asked of [2, 3]) {
      await eventually(() => expect(mock.callsTo("GET", "/api/sync/join")).toHaveLength(asked));
    }
    await screen.findByRole("button", { name: /^Vault: family/ });
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("asks again after a reload until there is an answer, and can be cancelled there too", async () => {
    const mock = installMock();
    mock.server.joinName = "family";
    mock.server.joinAnswers = Array.from({ length: 50 }, () => "RUNNING" as const);
    let refused = 0;
    mock.overrides.push((_, url) => (url === "/api/sync/join" && refused++ < 1 ? error429() : null));
    renderApp();
    await waitForVault();
    expect(screen.queryByRole("dialog")).toBeNull();
    await eventually(() => screen.getByRole("dialog", { name: "Add a synced vault" }));
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByRole("button", { name: "Cancel and lock" }));
    await screen.findByRole("button", { name: "Unlock" });
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("does not take an earlier join for this one", async () => {
    const mock = installMock();
    const earlier = JSON.stringify({ result: "JOINED", device: "iMac", publishedAt: null, removed: false });
    mock.overrides.push((method, url) => {
      if (url !== "/api/sync/join" || mock.callsTo("POST", url).length === 0) return null;
      if (method === "POST") throw new TypeError("Failed to fetch");
      return new Response(earlier, { status: 200, headers: { "Content-Type": "application/json" } });
    });
    const { submit } = await filled();
    await submit();
    await eventually(() => expect(formError()).toMatch(/no answer, and the vault was not added/));
    expect(toasts().join()).not.toMatch(/The vault was added/);
  });

  it("ends by locking when the folder does not answer", async () => {
    const mock = installMock();
    mock.server.joinAnswers = Array.from({ length: 50 }, () => "RUNNING" as const);
    const { user, dialog, submit } = await filled();
    await submit();
    await user.click(await within(dialog).findByRole("button", { name: "Cancel and lock" }));
    await screen.findByRole("button", { name: "Unlock" });
    expect(mock.server.dir.current.state).toBe("LOCKED");
    expect(screen.queryByRole("dialog")).toBeNull();
    const asked = mock.callsTo("GET", "/api/sync/join").length;
    await act(() => vi.advanceTimersByTimeAsync(3 * JOIN_POLL_MS));
    expect(mock.callsTo("GET", "/api/sync/join")).toHaveLength(asked);
  });

  it("still says what became of it if the page shows the new vault first", async () => {
    const mock = installMock();
    mock.server.joinAnswers = ["RUNNING"];
    const { submit, dialog } = await filled();
    await submit();
    await within(dialog).findByText(/This can take a while/);
    // the join ends, and the tab hears of it by its look at the state when it gets the focus
    const made = mock.server.dir.make();
    made.seed(SAMPLE_MASTER, true);
    mock.server.dir.add("family", made);
    mock.server.dir.currentName = "family";
    act(() => void window.dispatchEvent(new Event("focus")));
    await screen.findByRole("button", { name: /^Vault: family/, hidden: true });
    mock.overrides.push((method, url) => (method === "GET" && url === "/api/sync/join"
      ? new Response(JSON.stringify({ result: "JOINED", device: "iMac", publishedAt: null, removed: true }), { status: 200 }) : null));
    await eventually(() => expect(toasts().join()).toMatch(/iMac was removed from the sync/));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("shows nothing of the former vault afterwards, even if the new list cannot be read", async () => {
    const mock = installMock();
    const { submit } = await filled();
    expect(screen.getByText("github.com")).toBeTruthy();
    mock.overrides.push((method, url) => (method === "GET" && url === "/api/entries" ? error429() : null));
    await submit();
    await screen.findByRole("button", { name: /^Vault: family/ });
    expect(screen.queryByText("github.com")).toBeNull();
  });

  it("has a text for a state without a time, from a removed computer", async () => {
    const mock = installMock();
    mock.overrides.push((method, url) => (method === "POST" && url === "/api/sync/join"
      ? new Response(JSON.stringify({ result: "JOINED", device: "iMac", publishedAt: null, removed: true }), { status: 200 }) : null));
    const { submit } = await filled();
    await submit();
    await waitFor(() => expect(toasts().join()).toMatch(/as iMac had it\. Newer.*iMac was removed from the sync/s));
  });

  it("says that a lock elsewhere ended it", async () => {
    const mock = installMock();
    mock.server.joinAnswers = ["RUNNING", "NONE"];
    const { submit } = await filled();
    await submit();
    mock.server.dir.current.lock();
    await eventually(() => screen.getByRole("button", { name: "Unlock" }));
    expect(toasts().join()).toMatch(/was not added/);
  });

  it("lets the user choose between states, and sends both the epoch and the file", async () => {
    const mock = installMock();
    mock.server.joinAnswers = [error(409, "choose", "SYNC_JOIN_CHOICE", {
      choices: [CHOICE, { ...CHOICE, epoch: "e2", file: "77aa.hlsync", device: null, others: { e1: "CATCH_UP" }, removed: true }],
      unopened: [{ epoch: "e3", files: ["x.hlsync"], former: false }], unread: ["y.hlsync", "z.hlsync"], tooMany: true,
    })];
    const { user, submit } = await filled();
    await submit();
    const first = await screen.findByRole("radio", { name: /iMac, Dec 14, 2026.*recovery code 2.*replaced another state/ });
    await waitFor(() => expect(document.activeElement).toBe(first));
    expect(screen.getByRole("radio", { name: /computer without a name.*was removed from the sync since/ })).toBeTruthy();
    expect(screen.getByText(/^1 further state does not open/)).toBeTruthy();
    expect(screen.getByText(/^2 files could not be read/)).toBeTruthy();
    expect(screen.getByText(/more files than/)).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    await user.click(screen.getByRole("button", { name: "Continue with this one" }));
    expect(formError()).toBe("Choose one.");
    await user.click(first);
    await user.click(screen.getByRole("button", { name: "Continue with this one" }));
    await screen.findByRole("button", { name: /^Vault: family/ });
    expect(frames(mock)[1]!.slice(2, 4)).toEqual(["3f9c01ab.hlsync", "e1"]);
    expect(frames(mock)[1]![6]).toBe(SAMPLE_MASTER);
  });

  it("asks for a file only when the app does, and keeps the passphrase for it", async () => {
    const mock = installMock();
    mock.server.joinAnswers = [refusal("NAME_A_FILE")];
    const { user, dialog, submit } = await filled();
    expect(within(dialog).queryByLabelText(/^File/)).toBeNull();
    await submit();
    await user.type(await within(dialog).findByLabelText(/^File/), "77aa.hlsync");
    await submit();
    await screen.findByRole("button", { name: /^Vault: family/ });
    expect(frames(mock)[1]![2]).toBe("77aa.hlsync");
  });

  it("clears a wrong passphrase", async () => {
    const mock = installMock();
    mock.server.joinAnswers = [error(401, "Wrong master passphrase", "WRONG_MASTER")];
    const { dialog, submit } = await filled();
    await submit();
    await waitFor(() => expect(formError()).not.toBeNull());
    expect(within(dialog).getByLabelText<HTMLInputElement>("Master passphrase of that vault").value).toBe("");
  });

  it("works from the lock screen, in German", async () => {
    installMock({ initial: "locked" });
    await act(() => setLanguage("de"));
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderApp();
    await user.click(await screen.findByRole("button", { name: /^Tresor: / }));
    await user.click(await screen.findByRole("menuitem", { name: "Synchronisierten Tresor hinzufügen …" }));
    expect(await screen.findByRole("dialog", { name: "Synchronisierten Tresor hinzufügen" })).toBeTruthy();
  });
});
