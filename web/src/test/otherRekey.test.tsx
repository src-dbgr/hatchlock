// @vitest-environment jsdom
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLanguage } from "../i18n";
import { ApiError } from "../api/client";
import { isOutcome, renamedRecord, withEvent } from "../lib/rekeyRecord";
import { parseSecretFrame } from "../lib/secretFrame";
import { POLL_MS } from "../lib/slowRequest";
import { error, MOCK_REKEY_JOB } from "../../mock/server.ts";
import { axeViolations } from "./axe";
import { DEV_KEY_FILE, escape, formError, installMock, renderApp, SAMPLE_MASTER, text, toasts, waitForVault } from "./harness";

/** Not the fake one. */
const realTimeout = globalThis.setTimeout;
vi.setConfig({ testTimeout: 20_000 });

const NEW = "a new master passphrase";
const OPEN = "Look at the re-keyed vault…";
const JOB = `/api/sync/rekey/${MOCK_REKEY_JOB}`;
type Mock = ReturnType<typeof installMock>;

const refused = (problem: string) => error(409, "x", "SYNC_REKEY_REFUSED", { problem });
const answer = (result: string, taken: object | null = null) =>
  new Response(JSON.stringify({ result, job: MOCK_REKEY_JOB, found: null, taken }), { status: 200, headers: { "Content-Type": "application/json" } });
const error404 = () => new Response('{"error":"Not found"}', { status: 404 });
const error503 = () => new Response('{"error":"The app is shutting down"}', { status: 503 });
const frames = (mock: Mock, what: string, fields: number) => mock.callsTo("POST", `/api/sync/rekey/${what}`).map((c) => parseSecretFrame(c.body, fields).map(text));

beforeEach(() => {
  window.sessionStorage.clear();
  vi.useFakeTimers({ shouldAdvanceTime: true });
});
afterEach(async () => {
  vi.useRealTimers();
  await act(() => setLanguage("en"));
});

/** Lets time pass until `check` holds, however slow the machine is; then what `check` returned. */
async function eventually<T>(check: () => T): Promise<T> {
  for (let step = 0; ; step++) {
    try {
      return check();
    } catch (err) {
      if (step === 200) throw err;
    }
    await new Promise((resolve) => realTimeout(resolve, 20));
    await act(() => vi.advanceTimersByTimeAsync(POLL_MS / 4));
  }
}

function paused(found: object = {}): Mock {
  const mock = installMock({ sync: "rekeyed" });
  mock.server.rekeyFound = { ...found };
  return mock;
}

async function openForm() {
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
  renderApp();
  await waitForVault();
  await user.click(screen.getByRole("button", { name: "Sync" }));
  await user.click(await screen.findByRole("button", { name: OPEN }));
  const dialog = await screen.findByRole("dialog", { name: "Re-keyed on another computer" });
  const master = within(dialog).getByLabelText<HTMLInputElement>("Master passphrase chosen at the re-key");
  await waitFor(() => expect(document.activeElement).toBe(master));
  return { user, dialog, master, look: () => user.click(within(dialog).getByRole("button", { name: "Look" })) };
}

async function openFound() {
  const form = await openForm();
  await form.user.type(form.master, NEW);
  await form.look();
  await screen.findByRole("dialog", { name: "Take over the re-keyed vault?" });
  await waitFor(() => expect(document.activeElement?.className).toBe("sync-report")); // else the dialog takes the focus while the test types
  const own = within(form.dialog).getByLabelText<HTMLInputElement>("Master passphrase on this computer");
  return { ...form, own, take: () => form.user.click(within(form.dialog).getByRole("button", { name: "Take over" })) };
}

async function takes() {
  const opened = await openFound();
  await opened.user.type(opened.own, SAMPLE_MASTER);
  await opened.take();
  return opened;
}

const LOCKED_TAKEN = /^This computer has taken over the re-keyed vault/;
const LOCKED_UNKNOWN = /^This computer may have taken over the re-keyed vault/;

describe("looking at another computer's re-key", () => {
  it("shows what the file says, and changes nothing", async () => {
    const mock = paused({ device: "Mac\u202EBook", deletedHere: 1 });
    const { user, dialog, master, look } = await openForm();
    expect(document.activeElement).toBe(master);
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    await look();
    expect(formError()).toMatch(/^Enter the master passphrase that was chosen/);
    await user.type(master, "another one");
    await look();
    await waitFor(() => expect(formError()).toMatch(/does not open the file/));
    expect(master.value).toBe("");
    await user.type(master, NEW);
    await look();
    await screen.findByRole("dialog", { name: "Take over the re-keyed vault?" });
    expect(within(dialog).getByText(/^File made by Mac\?Book, Dec 30, 2026/)).toBeTruthy();
    expect(within(dialog).getByText(/^Opens with: master passphrase, recovery code 2$/)).toBeTruthy();
    expect(within(dialog).getByText(/^1 entry that only this computer has/)).toBeTruthy();
    expect(within(dialog).getByText(/^2 entries differ/)).toBeTruthy();
    expect(within(dialog).getByText(/^1 entry that was deleted here comes back/)).toBeTruthy();
    expect(within(dialog).queryByRole("radio")).toBeNull();
    expect(within(dialog).queryByRole("checkbox")).toBeNull();
    expect(dialog.querySelectorAll(".dialog-body form:not([hidden]) .warning")).toHaveLength(0);
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    expect(frames(mock, "preview", 4).at(-1)).toEqual(["", "", "", NEW]);
    expect(mock.callsTo("POST", "/api/sync/rekey/take")).toHaveLength(0);
  });

  it("tells every doubt", async () => {
    paused({
      concurrent: true, givenUp: true, formerUnknown: true, fromRemoved: true, thisComputerRemoved: true, tooMany: true, unread: ["a.hlsync"],
      unopened: [{ epoch: "e", files: ["b.hlsync"], former: false }], earlier: ["3f9c01ab.hlsync"], publishedAt: null, rekeyedAt: null,
    });
    await act(() => setLanguage("en"));
    const { dialog } = await openFound();
    for (const doubt of [/cannot rule out/, /re-keyed on this computer too/, /decided against this re-key before/, /was removed from the sync since/,
      /There, this computer is removed/, /may be a later re-key/, /could not be read/, /more files than/, /left out: 3f9c01ab\.hlsync/, /does not say when/]) {
      expect(within(dialog).getByText(doubt)).toBeTruthy();
    }
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
  });

  it("is offered as well for a known computer's file that pauses nothing, and sends the name of a file", async () => {
    const mock = paused({ givenUp: true });
    mock.server.sync = { state: "SYNCED", problem: null, complete: null, waiting: false };
    mock.server.syncPausing = [];
    mock.server.syncDevices = [{ ...mock.server.syncDevices[0]!, file: "OTHER_KEY" }];
    const { user, dialog, master, look } = await openForm();
    await user.type(within(dialog).getByLabelText(/^File \(only/), " 77aa01ab.hlsync ");
    await user.type(master, NEW);
    await look();
    await screen.findByRole("dialog", { name: "Take over the re-keyed vault?" });
    expect(frames(mock, "preview", 4)[0]![0]).toBe("77aa01ab.hlsync");
  });

  it("is not offered when no file has another key", async () => {
    const mock = paused();
    mock.server.syncPausing = [];
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Sync" }));
    await screen.findByText("iMac");
    expect(screen.queryByRole("button", { name: OPEN })).toBeNull();
  });

  it("asks for the key file that the answer is about, and sends both", async () => {
    const mock = paused();
    mock.server.rekeyAnswers = [refused("FORMER_KEY_FILE_NEEDED"), error(401, "x", "WRONG_KEY_FILE", { of: "rekey" })];
    const { user, dialog, master, look } = await openForm();
    await user.type(master, NEW);
    await look();
    const ownFile = await within(dialog).findByLabelText("Key file of this vault so far");
    await waitFor(() => expect(document.activeElement).toBe(ownFile));
    expect(master.value, "kept for the next try").toBe(NEW);
    await user.upload(ownFile, new File([DEV_KEY_FILE], "own.key"));
    await look();
    const file = within(dialog).getByLabelText(/^Its key file/);
    await waitFor(() => expect(file.getAttribute("aria-invalid")).toBe("true"));
    await user.upload(file, new File([DEV_KEY_FILE], "new.key"));
    await look();
    await screen.findByRole("dialog", { name: "Take over the re-keyed vault?" });
    expect(frames(mock, "preview", 4).at(-1)).toEqual(["", DEV_KEY_FILE.trim(), DEV_KEY_FILE.trim(), NEW]);
  });

  it("forgets a former passphrase, and says why", async () => {
    const mock = paused();
    mock.server.rekeyAnswers = [refused("FORMER_MASTER")];
    const { user, master, look } = await openForm();
    await user.type(master, NEW);
    await look();
    await waitFor(() => expect(formError()).toMatch(/from before the re-key/));
    expect(master.value).toBe("");
  });

  it("waits for a slow folder, and can be ended by a lock", async () => {
    const mock = paused();
    mock.server.rekeyAnswers = ["RUNNING", "RUNNING"];
    const { user, dialog, master, look } = await openForm();
    await user.type(master, NEW);
    await look();
    await waitFor(() => expect(document.activeElement).toBe(within(dialog).getByRole("button", { name: "Cancel and lock" })));
    escape(dialog);
    expect(screen.getByRole("dialog")).toBe(dialog);
    await eventually(() => screen.getByRole("dialog", { name: "Take over the re-keyed vault?" }));
    expect(mock.callsTo("GET", JOB)).toHaveLength(2);
    await user.click(within(dialog).getByRole("button", { name: "Back" }));
    mock.server.rekeyAnswers = Array.from({ length: 50 }, () => "RUNNING" as const);
    await look();
    await user.click(await within(dialog).findByRole("button", { name: "Cancel and lock" }));
    await screen.findByRole("button", { name: "Unlock" });
    const asked = mock.callsTo("GET", JOB).length;
    await act(() => vi.advanceTimersByTimeAsync(3 * POLL_MS));
    expect(mock.callsTo("GET", JOB)).toHaveLength(asked);
    expect(screen.queryByText(LOCKED_TAKEN)).toBeNull();
    expect(screen.queryByText(LOCKED_UNKNOWN)).toBeNull();
  });
});

describe("deciding about another computer's re-key", () => {
  it("takes it over with this computer's master passphrase, and says what was added", async () => {
    const mock = paused();
    const first = (await openFoundAfter(mock));
    const { user, dialog, own, take } = first;
    await take();
    expect(formError()).toBe("Enter your current master passphrase.");
    await user.type(own, "wrong one");
    await take();
    await waitFor(() => expect(formError()).toBe("The master passphrase is wrong."));
    expect(own.value).toBe("");
    await user.type(own, SAMPLE_MASTER);
    const lists = mock.callsTo("GET", "/api/entries").length;
    await take();
    await screen.findByRole("dialog", { name: "Re-keyed vault taken over" });
    expect(frames(mock, "take", 6).at(-1)!.slice(2)).toEqual([SAMPLE_MASTER, "cd".repeat(16), "", NEW]);
    expect(await within(dialog).findByText("github.com")).toBeTruthy();
    expect(within(dialog).getByText("Passkey: Yubi?key")).toBeTruthy();
    expect(within(dialog).getByText(/They are on the rotation list/)).toBeTruthy();
    expect(mock.callsTo("GET", "/api/entries").length).toBeGreaterThan(lists + 1); // the summary's and the list's
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    expect(window.sessionStorage.getItem("hatch-rekey"), "not read yet").not.toBeNull();
    await user.click(within(dialog).getByRole("button", { name: "Open the rotation list" }));
    expect(await screen.findByRole("dialog", { name: "Rotation list" })).toBeTruthy();
    expect(window.sessionStorage.getItem("hatch-rekey")).toBeNull();
  });

  async function openFoundAfter(mock: Mock) {
    const opened = await openFound();
    const entries = JSON.parse(await (await fetch("/api/entries", { headers: { Authorization: "Bearer test-token" } })).text()) as { id: string; site: string }[];
    mock.server.rekeyTaken = {
      added: [entries.find((e) => e.site === "github.com")!.id],
      droppedSlots: [{ kind: "passkey", label: "Yubi\u202Ekey" }, { kind: "master", label: "" }],
    };
    return opened;
  }

  it("says that no list names what was added, if there is none", async () => {
    paused().server.rekeyTaken = { added: ["x"], rotationList: false };
    await takes();
    const dialog = await screen.findByRole("dialog", { name: "Re-keyed vault taken over" });
    expect(within(dialog).getByText(/note them down/)).toBeTruthy();
    expect(within(dialog).queryByRole("button", { name: "Open the rotation list" })).toBeNull();
  });

  it("presets nothing when both re-keyed, and needs the doubt confirmed for either answer", async () => {
    const mock = paused({ concurrent: true, formerUnknown: true });
    const { user, dialog, own } = await openFound();
    await user.type(own, SAMPLE_MASTER);
    const submit = () => user.click(dialog.querySelector<HTMLElement>("form:not([hidden]) [type=submit]")!);
    await submit();
    expect(formError()).toBe("Choose which one stays.");
    await user.click(within(dialog).getByRole("radio", { name: /^The one of this computer/ }));
    await submit();
    expect(formError()).toMatch(/^Confirm that this is/);
    await user.click(within(dialog).getByRole("radio", { name: /^The one of the other computer/ }));
    await submit();
    expect(formError()).toMatch(/^Confirm that this is/);
    await user.click(within(dialog).getByRole("checkbox"));
    await user.click(within(dialog).getByRole("button", { name: "Back" }));
    await user.click(within(dialog).getByRole("button", { name: "Look" }));
    expect((await within(dialog).findByRole<HTMLInputElement>("checkbox")).checked, "asked anew with every look").toBe(false);
    await user.click(within(dialog).getByRole("checkbox"));
    await user.click(within(dialog).getByRole("radio", { name: /^The one of this computer/ }));
    await user.type(within(dialog).getByLabelText("Master passphrase on this computer"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Keep this computer’s" }));
    expect(await within(dialog).findByText("Up to date")).toBeTruthy();
    expect(within(dialog).getByRole<HTMLButtonElement>("button", { name: "Close dialog" }).disabled).toBe(false);
    expect(toasts().join()).toMatch(/This computer’s re-key stays/);
    expect(mock.callsTo("POST", "/api/sync/rekey/take")).toHaveLength(0);
    expect(mock.callsTo("POST", "/api/sync/rekey/keep")).toHaveLength(1);
  });

  it.each(["ANOTHER_SNAPSHOT", "GONE"])("has to look again after %s", async (problem) => {
    const mock = paused();
    const { user, own, take, master } = await openFound();
    mock.server.rekeyAnswers = [refused(problem)];
    await user.type(own, SAMPLE_MASTER);
    await take();
    await screen.findByRole("dialog", { name: "Re-keyed on another computer" });
    expect(formError()).not.toBeNull();
    expect(master.value).toBe(NEW);
    expect(window.sessionStorage.getItem("hatch-rekey")).toBeNull();
  });

  it("names an entry that is in the way", async () => {
    const mock = paused();
    const { user, own, take } = await openFound();
    mock.server.rekeyAnswers = [error(409, "x", "MERGE_REFUSED", { problem: "keyring-conflict", title: "Bank\u202E" })];
    await user.type(own, SAMPLE_MASTER);
    await take();
    await waitFor(() => expect(formError()).toMatch(/^The entry “Bank\?” cannot be added.*Delete it for good/));
  });

  it("says on the lock screen that another passphrase opens the vault, until it is unlocked", async () => {
    const mock = paused();
    mock.server.rekeyTaken = null; // the app locked itself right after
    await takes();
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await screen.findByText(LOCKED_TAKEN);
    // "Forgot", and back
    await user.click(screen.getByRole("button", { name: /Forgot/ }));
    await user.click(await screen.findByRole("button", { name: /Cancel|Back/ }));
    expect(await screen.findByText(LOCKED_TAKEN)).toBeTruthy();
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitForVault();
    expect(window.sessionStorage.getItem("hatch-rekey")).toBeNull();
    await user.click(screen.getByRole("button", { name: /^Lock/ }));
    await screen.findByRole("button", { name: "Unlock" });
    expect(screen.queryByText(LOCKED_TAKEN)).toBeNull();
  });

  it("learns after a lock that the vault was written, even before the lock is confirmed", async () => {
    const mock = paused();
    mock.server.rekeyTaken = null;
    mock.server.rekeyAnswers = [];
    const { user, dialog, own, take } = await openFound();
    mock.server.rekeyAnswers = ["RUNNING"];
    await user.type(own, SAMPLE_MASTER);
    await take();
    let refusedLocks = 0;
    mock.overrides.push((method, url) => (method === "POST" && url === "/api/lock" && refusedLocks++ < 2 ? new Response("{}", { status: 429 }) : null));
    await user.click(await within(dialog).findByRole("button", { name: "Cancel and lock" }));
    await eventually(() => screen.getByText(LOCKED_TAKEN));
    expect(screen.queryByText("github.com")).toBeNull();
    expect(mock.server.dir.current.state).toBe("LOCKED");
  });

  it("says that nothing was changed if the lock came first", async () => {
    const mock = paused();
    const { user, dialog, own, take } = await openFound();
    mock.server.rekeyAnswers = ["RUNNING", "RUNNING", error(409, "x", "VAULT_STATE", { state: "LOCKED" })];
    await user.type(own, SAMPLE_MASTER);
    await take();
    await user.click(await within(dialog).findByRole("button", { name: "Cancel and lock" }));
    await screen.findByRole("button", { name: "Unlock" });
    await eventually(() => expect(toasts().join()).toMatch(/locked before that\. Nothing was changed/));
    expect(screen.queryByText(LOCKED_TAKEN)).toBeNull();
    expect(window.sessionStorage.getItem("hatch-rekey")).toBeNull();
  });

  it.each(["no answer", "another tab asked since"])("does not know the outcome: %s", async (how) => {
    const mock = paused();
    const { user, own, take } = await openFound();
    if (how === "no answer") {
      mock.overrides.push((_, url) => {
        if (url === "/api/sync/rekey/take") throw new TypeError("Failed to fetch");
        return null;
      });
    } else mock.server.rekeyAnswers = ["RUNNING", error(404, "Not found")];
    await user.type(own, SAMPLE_MASTER);
    await take();
    await eventually(() => expect(toasts().join()).toMatch(/may have been taken over all the same/));
    await screen.findByRole("button", { name: OPEN });
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Close dialog" }).disabled).toBe(false);
    await user.click(screen.getByRole("button", { name: "Close dialog" }));
    await user.click(screen.getByRole("button", { name: /^Lock/ }));
    expect(await screen.findByText(LOCKED_UNKNOWN)).toBeTruthy();
  });

  it("tells the outcome also after a reload of the page", async () => {
    const mock = installMock();
    window.sessionStorage.setItem("hatch-rekey", JSON.stringify({ vault: { decision: "take", job: MOCK_REKEY_JOB, changed: null } }));
    let asked = 0;
    const taken = { added: [], copies: [], deletedHere: [], notAdded: ["x"], droppedSlots: [], rotationList: true, earlier: [] };
    mock.overrides.push((_, url) => (url === JOB ? answer(asked++ === 0 ? "RUNNING" : "TAKEN", asked > 1 ? taken : null) : null));
    renderApp();
    await waitForVault();
    const dialog = await eventually(() => screen.getByRole("dialog", { name: "Re-keyed vault taken over" }));
    expect(within(dialog).getByText(/^The version of 1 entry was not added/)).toBeTruthy();
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    expect(window.sessionStorage.getItem("hatch-rekey")).toBeNull();
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it.each([["taken", LOCKED_TAKEN], [null, LOCKED_UNKNOWN]])("keeps the notice of the lock screen over a reload: %s", async (changed, shown) => {
    installMock({ initial: "locked" });
    window.sessionStorage.setItem("hatch-rekey", JSON.stringify({ vault: { decision: "take", job: null, changed } }));
    renderApp();
    expect(await screen.findByText(shown)).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
  });

  it("does not show the notice for another vault", async () => {
    installMock({ initial: "locked" });
    window.sessionStorage.setItem("hatch-rekey", JSON.stringify({ work: { decision: "take", job: null, changed: "taken" } }));
    renderApp();
    await screen.findByRole("button", { name: "Unlock" });
    expect(screen.queryByText(LOCKED_TAKEN)).toBeNull();
  });

  it("tells it on the lock screen too if the lock came before the summary was read", async () => {
    paused().server.rekeyTaken = { added: ["x"] };
    await takes();
    await screen.findByRole("dialog", { name: "Re-keyed vault taken over" });
    await act(() => vi.advanceTimersByTimeAsync(301_000)); // the automatic lock
    expect(await screen.findByText(LOCKED_TAKEN)).toBeTruthy();
  });

  it("tells it also if the complete answer comes while the page is locking", async () => {
    const mock = paused();
    const { user, dialog, own, take } = await openFound();
    let arrive = (): void => undefined;
    mock.overrides.push((_, url) => (url !== "/api/sync/rekey/take" ? null : new Promise<Response>((resolve) => {
      arrive = () => resolve(answer("TAKEN", { added: ["x"], copies: [], deletedHere: [], notAdded: [], droppedSlots: [], rotationList: false, earlier: [] }));
    })));
    await user.type(own, SAMPLE_MASTER);
    await take();
    await user.click(await within(dialog).findByRole("button", { name: "Cancel and lock" }));
    await screen.findByRole("button", { name: "Unlock" });
    await act(async () => arrive());
    expect(await screen.findByText(LOCKED_TAKEN)).toBeTruthy();
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    const summary = await screen.findByRole("dialog", { name: "Re-keyed vault taken over" });
    expect(await within(summary).findByText("1 more without a title here")).toBeTruthy();
  });

  it("says nothing of another passphrase if it is not known whether the own one was kept", async () => {
    const mock = paused({ concurrent: true });
    const { user, dialog, own } = await openFound();
    mock.overrides.push((_, url) => {
      if (url === "/api/sync/rekey/keep") throw new TypeError("Failed to fetch");
      return null;
    });
    await user.click(within(dialog).getByRole("radio", { name: /^The one of this computer/ }));
    await user.type(own, SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Keep this computer’s" }));
    await eventually(() => expect(toasts().join()).toMatch(/the vault did not change/));
    expect(window.sessionStorage.getItem("hatch-rekey")).toBeNull();
  });

  it("does not take the end of the app for an outcome", async () => {
    const mock = paused();
    const { user, own, take } = await openFound();
    mock.server.rekeyAnswers = ["RUNNING"];
    await user.type(own, SAMPLE_MASTER);
    await take();
    mock.overrides.push((_, url) => (url === JOB ? error503() : null));
    await eventually(() => expect(JSON.parse(window.sessionStorage.getItem("hatch-rekey")!)).toMatchObject({ vault: { changed: "unknown" } }));
  });

  it("remembers each vault on its own", () => {
    const taken = withEvent(withEvent({}, "a", { kind: "changed", changed: "taken" }), "b", { kind: "sent", decision: "take" });
    expect(Object.keys(taken).sort(), "one for each vault").toEqual(["a", "b"]);
    expect(withEvent(taken, "a", { kind: "over" })).toEqual({ b: { decision: "take", job: null, changed: null } });
  });

  it.each(["keep", "take"])("keeps what is being typed when a decision ends after a reload: %s", async (decision) => {
    const mock = installMock();
    window.sessionStorage.setItem("hatch-rekey", JSON.stringify({ vault: { decision, job: MOCK_REKEY_JOB, changed: null } }));
    let ends = false;
    const taken = { added: [], copies: [], deletedHere: [], notAdded: [], droppedSlots: [], rotationList: true, earlier: [] };
    mock.overrides.push((_, url) => (url === JOB ? answer(!ends ? "RUNNING" : decision === "keep" ? "KEPT" : "TAKEN", ends && decision === "take" ? taken : null) : null));
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderApp();
    await waitForVault();
    const search = await screen.findByRole<HTMLInputElement>("searchbox");
    await user.type(search, "git");
    ends = true;
    if (decision === "keep") await eventually(() => expect(toasts().join()).toMatch(/re-key stays/));
    else await user.click(within(await eventually(() => screen.getByRole("dialog", { name: "Re-keyed vault taken over" }))).getByRole("button", { name: "Close" }));
    expect(screen.getByRole("searchbox")).toBe(search);
    expect(search.value).toBe("git");
  });

  it("shows the summary again after a reload before it was closed", async () => {
    const mock = installMock();
    const taken = { added: ["x"], copies: [], deletedHere: [], notAdded: [], droppedSlots: [], rotationList: false, earlier: [] };
    window.sessionStorage.setItem("hatch-rekey", JSON.stringify({ vault: { decision: "take", job: MOCK_REKEY_JOB, changed: "taken" } }));
    mock.overrides.push((_, url) => (url === JOB ? answer("TAKEN", taken) : null));
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderApp();
    const dialog = await eventually(() => screen.getByRole("dialog", { name: "Re-keyed vault taken over" }));
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    expect(window.sessionStorage.getItem("hatch-rekey")).toBeNull();
  });

  it("keeps the notice if the app was started anew since", async () => {
    const mock = installMock({ initial: "locked" });
    window.sessionStorage.setItem("hatch-rekey", JSON.stringify({ vault: { decision: "take", job: MOCK_REKEY_JOB, changed: "taken" } }));
    mock.overrides.push((_, url) => (url === JOB ? error404() : null));
    renderApp();
    await eventually(() => expect(mock.callsTo("GET", JOB)).toHaveLength(1));
    await act(() => vi.advanceTimersByTimeAsync(3 * POLL_MS));
    expect(await screen.findByText(LOCKED_TAKEN)).toBeTruthy();
    expect(toasts()).toEqual([]);
  });

  it("does not take the user out of the recovery screen", async () => {
    const mock = installMock({ initial: "locked" });
    window.sessionStorage.setItem("hatch-rekey", JSON.stringify({ vault: { decision: "take", job: MOCK_REKEY_JOB, changed: null } }));
    let ends = false;
    mock.overrides.push((_, url) => (url === JOB ? answer(ends ? "TAKEN" : "RUNNING") : null));
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderApp();
    await user.click(await screen.findByRole("button", { name: /Forgot/ }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Unlock" })).toBeNull());
    ends = true;
    await eventually(() => expect(JSON.parse(window.sessionStorage.getItem("hatch-rekey")!).vault.changed).toBe("taken"));
    await act(() => vi.advanceTimersByTimeAsync(POLL_MS));
    expect(screen.queryByRole("button", { name: "Unlock" })).toBeNull();
  });

  it("knows a decision that was never sent", () => {
    const late = new ApiError(0, "x");
    late.superseded = true;
    expect(isOutcome(late, false), "sent, then the app was started anew").toBe(false);
    late.sent = false;
    expect(isOutcome(late, false)).toBe(true);
    expect(isOutcome(late, true), "a question that was not sent says nothing").toBe(false);
    expect(isOutcome(new ApiError(409, "x", "SYNC_REKEY_RUNNING"), false), "the browser sent it twice: the first goes on").toBe(false);
  });

  it("follows a vault that is renamed, and ends with one that is deleted", () => {
    const records = withEvent({}, "a", { kind: "changed", changed: "taken" });
    expect(renamedRecord(records, "a", "b")).toEqual({ b: records.a });
    expect(renamedRecord(records, "a", null)).toEqual({});
    expect(renamedRecord(records, "c", null)).toBe(records);
  });

  it("works in German", async () => {
    paused({ concurrent: true, formerUnknown: true });
    await act(() => setLanguage("de"));
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderApp();
    await user.click(await screen.findByRole("button", { name: "Sync" }));
    await user.click(await screen.findByRole("button", { name: "Neu verschlüsselten Tresor ansehen …" }));
    await user.type(await screen.findByLabelText("Beim Neuverschlüsseln gewähltes Master-Passwort"), NEW);
    await user.click(screen.getByRole("button", { name: "Ansehen" }));
    expect(await screen.findByRole("dialog", { name: "Neu verschlüsselten Tresor übernehmen?" })).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
  });
});
