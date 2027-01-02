// @vitest-environment jsdom
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { HELD_RETRIES_MS } from "../components/SyncDialog";
import { setLanguage } from "../i18n";
import { parseSecretFrame } from "../lib/secretFrame";
import { mockHeldSlot } from "../../mock/server.ts";
import { axeViolations } from "./axe";
import { DEV_KEY_FILE, formError, installMock, renderApp, SAMPLE_MASTER, text, toasts, waitForVault } from "./harness";

const SYNCED = { state: "SYNCED", problem: null, complete: "2026-12-31T10:00:00Z", waiting: false } as const;
const NEW = "a new master passphrase";

type Mock = ReturnType<typeof installMock>;

function synced(): Mock {
  const mock = installMock();
  mock.server.sync = SYNCED;
  return mock;
}

async function openSync() {
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await user.click(screen.getByRole("button", { name: "Sync" }));
  const dialog = await screen.findByRole("dialog", { name: "Sync" });
  return { user, dialog };
}

async function decide(name: string) {
  const opened = await openSync();
  await opened.user.click(await screen.findByRole("button", { name: `Decide: ${name}` }));
  return { user: opened.user, dialog: await screen.findByRole("dialog", { name: "Was this you?" }) };
}

afterEach(async () => {
  await act(() => setLanguage("en"));
});

describe("setting the folder sync up", () => {
  it("asks for the folder and a name for this computer, and says what the folder will hold", async () => {
    const mock = installMock();
    const { user, dialog } = await openSync();
    const folder = await within(dialog).findByLabelText("Sync folder");
    expect(document.activeElement).toBe(folder);
    expect(within(dialog).getByText(/complete encrypted copies of this vault/)).toBeTruthy();
    expect(within(dialog).queryByText(/vault file itself/)).toBeNull();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });

    const start = within(dialog).getByRole("button", { name: "Start syncing" });
    await user.click(start);
    expect(formError()).toBe("Enter the sync folder.");
    await user.type(folder, "Dropbox");
    await user.click(start);
    expect(formError()).toBe("Enter a name for this computer.");
    await user.type(within(dialog).getByLabelText("Name of this computer"), " MacBook ");
    expect(mock.callsTo("POST", "/api/sync")).toHaveLength(0);
    await user.click(start);
    await waitFor(() => expect(formError()).toBe("Enter the full path of the folder, from the drive or the root on."));
    await user.clear(folder);
    await user.type(folder, "/home/me/Dropbox");
    await user.click(start);
    await within(dialog).findByText("Up to date");
    expect(JSON.parse(text(mock.callsTo("POST", "/api/sync").at(-1)!.body))).toEqual({ folder: "/home/me/Dropbox", exchange: "vault", label: "MacBook" });
    expect(await within(dialog).findByText("/home/me/Dropbox › vault")).toBeTruthy();
    expect(within(dialog).getByText("iMac")).toBeTruthy();
    expect(mock.callsTo("GET", "/api/sync"), "once at the opening and once after the change").toHaveLength(2);
  });

  it("warns when the vault file itself lies in a cloud folder", async () => {
    installMock().server.vaultCopiedBy = "ICLOUD";
    const { dialog } = await openSync();
    expect(await within(dialog).findByText(/vault file itself .*\(iCloud\)/)).toBeTruthy();
  });

  it("cannot be done for a read-only vault", async () => {
    installMock({ readOnly: "NOT_WRITABLE" });
    const { dialog } = await openSync();
    expect((await within(dialog).findByRole<HTMLButtonElement>("button", { name: "Start syncing" })).disabled).toBe(true);
  });
});

describe("the sync of this computer", () => {
  it("says why it is paused, and syncs now", async () => {
    const mock = synced();
    mock.server.sync = { ...SYNCED, state: "PAUSED", problem: "NO_FOLDER", waiting: true };
    const { user, dialog } = await openSync();
    expect(await within(dialog).findByText("Paused")).toBeTruthy();
    expect(within(dialog).getByText(/The sync folder cannot be opened/)).toBeTruthy();
    expect(within(dialog).getByText(/not in the folder yet/)).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    await user.click(within(dialog).getByRole("button", { name: "Sync now" }));
    await waitFor(() => expect(mock.callsTo("POST", "/api/sync/now")).toHaveLength(1));
  });

  it("shows a problem of a newer version as an unexpected one", async () => {
    synced().server.sync = { ...SYNCED, state: "PAUSED", problem: "SOMETHING_NEW" };
    const { dialog } = await openSync();
    expect(await within(dialog).findByText(/An unexpected error/)).toBeTruthy();
  });

  it("asks for its details once, not with every look at the state", async () => {
    const mock = synced();
    const { user, dialog } = await openSync();
    await user.click(await within(dialog).findByRole("button", { name: "Sync now" }));
    await waitFor(() => expect(mock.callsTo("POST", "/api/sync/now")).toHaveLength(1));
    expect(mock.callsTo("GET", "/api/sync")).toHaveLength(1);
  });

  it("stops, without the others only after that failed", async () => {
    const mock = synced();
    mock.server.leaveResult = "FAILED";
    mock.server.hold(mockHeldSlot("a", "passkey"));
    const { user } = await openSync();
    await user.click(await screen.findByRole("button", { name: "Stop syncing here…" }));
    const dialog = await screen.findByRole("dialog", { name: "Stop syncing on this computer?" });
    expect(within(dialog).getByText(/It is dropped/)).toBeTruthy();
    expect(within(dialog).queryByRole("button", { name: "Stop at once" })).toBeNull();
    await user.click(within(dialog).getByRole("button", { name: "Stop syncing" }));
    await user.click(await within(dialog).findByRole("button", { name: "Stop at once" }));
    await waitFor(() => expect(mock.server.sync).toBeNull());
    expect(mock.callsTo("POST", "/api/sync/leave").map((c) => JSON.parse(text(c.body)).tellOthers)).toEqual([true, false]);
    expect(await screen.findByLabelText("Sync folder")).toBeTruthy();
    expect(mock.callsTo("GET", "/api/sync")).toHaveLength(2);
    expect(screen.queryByText(/changed on another computer/)).toBeNull();
  });
});

describe("a file with an unknown key", () => {
  const FILES = [{ id: "a".repeat(32), file: "77aa01ab.hlsync", device: "77aa01ab" }, { id: "b".repeat(32), file: "copy\u202E.hlsync", device: null }];
  const paused = () => {
    const mock = synced();
    mock.server.sync = { ...SYNCED, state: "PAUSED", problem: "OTHER_KEY", complete: null };
    mock.server.syncPausing = FILES;
    mock.server.syncOtherKey = true;
    return mock;
  };

  it("pauses the sync until each is ignored", async () => {
    const mock = paused();
    const { user, dialog } = await openSync();
    expect(await within(dialog).findByText(/made with a key that this vault does not know/)).toBeTruthy();
    expect(within(dialog).getByText("under the name of iMac")).toBeTruthy();
    expect(within(dialog).getByText(/take the re-keyed vault over/)).toBeTruthy();
    expect(within(dialog).queryByText(/The folder also holds files/)).toBeNull();
    expect(dialog.textContent).not.toContain("\u202E");
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    await user.click(within(dialog).getByRole("button", { name: "Ignore the file: 77aa01ab.hlsync" }));
    const ask = await screen.findByRole("dialog", { name: "Ignore this file?" });
    expect(within(ask).getByText(/Only do this if nobody re-keyed/)).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    expect(mock.callsTo("POST", "/api/sync/ignore")).toHaveLength(0);
    await user.click(within(ask).getByRole("button", { name: "Ignore file" }));
    await user.click(await screen.findByRole("button", { name: /^Ignore the file: copy/ }));
    expect(screen.queryByText("under the name of iMac")).toBeNull();
    await user.click(await screen.findByRole("button", { name: "Ignore file" }));
    expect(await screen.findByText("Up to date")).toBeTruthy();
    await waitFor(() => expect(screen.queryByText("Was this vault re-keyed on another computer?")).toBeNull());
    expect(mock.callsTo("POST", "/api/sync/ignore").map((c) => JSON.parse(text(c.body)).id)).toEqual([FILES[0]!.id, FILES[1]!.id]);
  });

  it("is shown as well if the pause begins while the dialog is open", async () => {
    const mock = synced();
    const { dialog } = await openSync();
    await within(dialog).findByText("Up to date");
    mock.server.syncPausing = FILES;
    mock.server.sync = { ...SYNCED, state: "PAUSED", problem: "OTHER_KEY", complete: null };
    act(() => void document.dispatchEvent(new Event("visibilitychange")));
    expect(await within(dialog).findByRole("button", { name: "Ignore the file: 77aa01ab.hlsync" })).toBeTruthy();
    expect(mock.callsTo("GET", "/api/sync")).toHaveLength(2);
  });

  it("says so if it is another one by now, or takes long", async () => {
    const mock = paused();
    mock.server.ignoreResult = "RUNNING";
    const { user } = await openSync();
    await user.click(await screen.findByRole("button", { name: "Ignore the file: 77aa01ab.hlsync" }));
    await user.click(await screen.findByRole("button", { name: "Ignore file" }));
    expect(await screen.findByText(/as soon as it can look into the folder/)).toBeTruthy();
    await user.click(await screen.findByRole("button", { name: "Ignore the file: 77aa01ab.hlsync" }));
    mock.server.syncPausing = [{ ...FILES[0]!, id: "c".repeat(32) }];
    await user.click(await screen.findByRole("button", { name: "Ignore file" }));
    expect(await screen.findByText(/not the one that was found last/)).toBeTruthy();
    expect(await screen.findByRole("button", { name: "Ignore the file: 77aa01ab.hlsync" })).toBeTruthy();
  });
});

describe("a new computer", () => {
  const PC = { id: "0b5e55ed", label: "PC\u202Eevil", added: "2026-12-30T09:00:00Z", removed: null };
  const NAS = { id: "0b5e55ee", label: "", added: "2026-12-31T09:00:00Z", removed: null };

  it("is announced above the list until the user says that it is theirs", async () => {
    const mock = synced();
    mock.server.newDevices = [PC];
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    const banner = await screen.findByRole("region", { name: "New computers" });
    expect(within(banner).getByText(/syncs this vault: PC\?evil\./)).toBeTruthy();
    await user.click(within(banner).getByRole("button", { name: "Review" }));
    const dialog = await screen.findByRole("dialog", { name: "Sync" });
    const mine = await within(dialog).findByRole("button", { name: "It is mine: PC?evil, 0b5e55ed" });
    expect(within(dialog).getByText(/Not yours\?.*Stop syncing on all computers/)).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    expect(mock.callsTo("POST", "/api/sync/new-devices/seen"), "looking is no answer").toHaveLength(0);
    await user.click(mine);
    await waitFor(() => expect(screen.queryByText("New computers")).toBeNull());
    expect(JSON.parse(text(mock.callsTo("POST", "/api/sync/new-devices/seen")[0]!.body))).toEqual({ ids: [PC.id] });
    expect(document.activeElement).toBe(within(dialog).getByRole("button", { name: "Sync now" }));
    expect(screen.queryByRole("region", { name: "New computers" })).toBeNull();
  });

  it("is one of several, each with its own answer", async () => {
    const mock = synced();
    mock.server.newDevices = [PC, NAS];
    const { user, dialog } = await openSync();
    expect(screen.getByText("2 other computers sync this vault or did so.")).toBeTruthy();
    await user.click(await within(dialog).findByRole("button", { name: "It is mine: Computer without a name (0b5e55ee), 0b5e55ee" }));
    await waitFor(() => expect(mock.server.newDevices).toEqual([PC]));
    await waitFor(() => expect(within(dialog).queryByRole("button", { name: /0b5e55ee/ })).toBeNull());
    expect(within(dialog).getByRole("button", { name: "It is mine: PC?evil, 0b5e55ed" })).toBeTruthy();
  });

  it("is announced too if it was removed after its changes arrived", async () => {
    const mock = synced();
    mock.server.newDevices = [{ id: "0b5e55ef", label: null, added: null, removed: "2026-12-31T12:00:00Z" }];
    const { user, dialog } = await openSync();
    expect(screen.getByText(/synced this vault and was then removed from the sync: Computer without a name \(0b5e55ef\)/)).toBeTruthy();
    expect(await within(dialog).findByText(/^removed from the sync on .*2026/)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: /^It is mine/ }));
    await waitFor(() => expect(mock.server.newDevices).toHaveLength(0));
  });

  it("says when it has the name of another one", async () => {
    synced().server.newDevices = [{ ...PC, label: "macBook  " }, NAS];
    const { dialog } = await openSync();
    expect(await within(dialog).findAllByText(/has the same name/)).toHaveLength(1);
    expect(within(dialog).getByText("0b5e55ed")).toBeTruthy();
  });

  it.each([["/api/sync/slots", "It is mine: PC?evil, 0b5e55ed"], ["/api/sync/new-devices", "Decide: New recovery code"]])("is not hidden by the other list, nor hides it: %s fails", async (failing, shown) => {
    const mock = synced();
    mock.server.newDevices = [PC];
    mock.server.hold(mockHeldSlot("a", "recovery"));
    mock.overrides.push((_, url) => (url === failing ? new Response('{"error":"x","reason":"VAULT_STORAGE"}', { status: 500 }) : null));
    const { dialog } = await openSync();
    expect(await within(dialog).findByRole("button", { name: shown })).toBeTruthy();
    expect(within(dialog).getByText(/could not be read just now/)).toBeTruthy();
  });

  it("stays announced if the answer did not arrive", async () => {
    const mock = synced();
    mock.server.newDevices = [PC];
    mock.overrides.push((_, url) => (url === "/api/sync/new-devices/seen" ? new Response('{"error":"Cannot write","reason":"VAULT_STORAGE"}', { status: 500 }) : null));
    const { user, dialog } = await openSync();
    await user.click(await within(dialog).findByRole("button", { name: /^It is mine/ }));
    await waitFor(() => expect(toasts()).not.toHaveLength(0));
    expect(within(dialog).getByRole("button", { name: /^It is mine/ })).toBeTruthy();
  });
});

describe("unlock methods of other computers", () => {
  it("are announced above the list, and nothing without them", async () => {
    const mock = synced();
    mock.server.hold(mockHeldSlot("a", "recovery"));
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    const banner = await screen.findByRole("region", { name: "Changed on another computer" });
    await user.click(within(banner).getByRole("button", { name: "Review" }));
    const dialog = await screen.findByRole("dialog", { name: "Sync" });
    expect(await within(dialog).findByText("New recovery code")).toBeTruthy();
    expect(within(dialog).getByText(/^iMac, /)).toBeTruthy();
    expect(mock.callsTo("GET", "/api/sync/slots")).toHaveLength(1);
  });

  it("are not asked for without sync", async () => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    expect(mock.callsTo("GET", "/api/sync/slots")).toHaveLength(0);
  });

  it("takes a new master passphrase over by typing it", async () => {
    const mock = synced();
    mock.server.hold(mockHeldSlot("a", "master"), { master: NEW });
    const { user, dialog } = await decide("New master passphrase");
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    expect(within(dialog).queryByText(/without a key file/)).toBeNull();
    const input = within(dialog).getByLabelText("New master passphrase");
    await user.type(input, "another one");
    await user.click(within(dialog).getByRole("button", { name: "Yes, take it over" }));
    await waitFor(() => expect(formError()).toBe("This is not the new master passphrase from the other computer."));
    expect((input as HTMLInputElement).value).toBe("");
    await user.type(input, NEW);
    await user.click(within(dialog).getByRole("button", { name: "Yes, take it over" }));
    await waitFor(() => expect(mock.server.held).toHaveLength(0));
    const [token, keyFile, master] = parseSecretFrame(mock.callsTo("POST", "/api/sync/slots/master").at(-1)!.body, 3);
    expect([text(token!), text(keyFile!), text(master!)]).toEqual(["a".repeat(64), "", NEW]);
    await waitFor(() => expect(screen.queryByText("Changed on another computer")).toBeNull());
  });

  it("asks for the key file of the new master, and says when the key file goes", async () => {
    const mock = synced();
    mock.server.hold(mockHeldSlot("a", "master", { needsKeyFile: true }), { master: NEW, keyFile: DEV_KEY_FILE });
    mock.server.hold(mockHeldSlot("b", "master", { dropsKeyFile: true, from: [] }), { master: NEW });
    const opened = await openSync();
    const buttons = await screen.findAllByRole("button", { name: "Decide: New master passphrase" });
    await opened.user.click(buttons[0]!);
    let dialog = await screen.findByRole("dialog", { name: "Was this you?" });
    await opened.user.type(within(dialog).getByLabelText("New master passphrase"), NEW);
    await opened.user.click(within(dialog).getByRole("button", { name: "Yes, take it over" }));
    expect(formError()).toBe("Choose your key file.");
    await opened.user.upload(within(dialog).getByLabelText("Its key file"), new File([DEV_KEY_FILE], "vault.key"));
    await opened.user.click(within(dialog).getByRole("button", { name: "Yes, take it over" }));
    await waitFor(() => expect(mock.server.held).toHaveLength(1));
    await opened.user.click(await screen.findByRole("button", { name: "Decide: New master passphrase" }));
    dialog = await screen.findByRole("dialog", { name: "Was this you?" });
    expect(within(dialog).getByText(/opens on this computer without its key file/)).toBeTruthy();
    expect(within(dialog).getByText("from an unknown computer")).toBeTruthy();
  });

  it("confirms anything else with the master passphrase of this computer", async () => {
    const mock = synced();
    const change = mockHeldSlot("c", "passkey", { added: false });
    mock.server.hold({ ...change, slot: { ...change.slot, label: "Yubi\u202Ekey" } });
    const { user, dialog } = await decide("Passkey removed: Yubi?key");
    await user.type(within(dialog).getByLabelText("Master passphrase on this computer"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Yes, take it over" }));
    await waitFor(() => expect(mock.server.held).toHaveLength(0));
    const frame = parseSecretFrame(mock.callsTo("POST", "/api/sync/slots/confirm")[0]!.body, 4);
    expect([text(frame[2]!), text(frame[3]!)]).toEqual([SAMPLE_MASTER, "c".repeat(64)]);
  });

  it("decides a conflict only after the user said which side stays", async () => {
    const mock = synced();
    mock.server.hold(mockHeldSlot("a", "recovery", { conflict: true }));
    mock.server.hold(mockHeldSlot("b", "master", { conflict: true }), { master: NEW });
    const { user, dialog } = await decide("New recovery code");
    expect(within(dialog).queryByLabelText("Master passphrase on this computer")).toBeNull();
    expect(within(dialog).queryByText(/Destroy the old sheet/)).toBeNull();
    await user.click(within(dialog).getByRole("button", { name: "Continue" }));
    expect(formError()).toBe("Choose which one stays.");
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    await user.click(within(dialog).getByRole("radio", { name: "Use the one from the other computer" }));
    expect(within(dialog).getByText(/Destroy the old sheet/)).toBeTruthy();
    await user.click(within(dialog).getByRole("radio", { name: "Keep the one of this computer" }));
    expect(within(dialog).queryByText(/Destroy the old sheet/)).toBeNull();
    await user.type(within(dialog).getByLabelText("Master passphrase on this computer"), `${SAMPLE_MASTER}{Enter}`);
    await waitFor(() => expect(mock.server.held).toHaveLength(1));
    expect(mock.callsTo("POST", "/api/sync/slots/keep")).toHaveLength(1);
    expect(mock.callsTo("POST", "/api/sync/slots/confirm")).toHaveLength(0);

    await user.click(await screen.findByRole("button", { name: "Decide: New master passphrase" }));
    const next = await screen.findByRole("dialog", { name: "Was this you?" });
    await user.click(within(next).getByRole("radio", { name: "Use the one from the other computer" }));
    await user.type(within(next).getByLabelText("New master passphrase"), "half typed");
    await user.click(within(next).getByRole("radio", { name: "Keep the one of this computer" }));
    const own = within(next).getByLabelText<HTMLInputElement>("Master passphrase on this computer");
    expect(own.value).toBe("");
    await user.type(own, SAMPLE_MASTER);
    await user.click(within(next).getByRole("button", { name: "Keep it" }));
    await waitFor(() => expect(mock.server.held).toHaveLength(0));
    expect(mock.callsTo("POST", "/api/sync/slots/keep")).toHaveLength(2);
    expect(mock.callsTo("POST", "/api/sync/slots/master")).toHaveLength(0);
  });

  it("offers only the own side if the other cannot be taken over", async () => {
    const mock = synced();
    mock.server.hold(mockHeldSlot("a", "recovery", { conflict: true, possible: false }));
    const { dialog } = await decide("New recovery code");
    expect(within(dialog).getAllByRole("radio")).toHaveLength(1);
  });

  it("says that the list could not be read, and asks again", async () => {
    const mock = synced();
    mock.server.hold(mockHeldSlot("a", "recovery"));
    let refused = 0;
    mock.overrides.push((_, url) => (url === "/api/sync/slots" && refused++ < 2 ? new Response('{"error":"x","reason":"VAULT_STORAGE"}', { status: 500 }) : null));
    const { user, dialog } = await openSync();
    await user.click(await within(dialog).findByRole("button", { name: "Try again" }));
    expect(await within(dialog).findByText("New recovery code")).toBeTruthy();
    expect(within(dialog).queryByText(/could not be read/)).toBeNull();
  });

  it("stops asking by itself after a while, so that the app can still lock", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const mock = synced();
      mock.overrides.push((_, url) => (url === "/api/sync/slots" ? new Response('{"error":"x","reason":"VAULT_STORAGE"}', { status: 500 }) : null));
      renderApp();
      await waitForVault();
      expect(await screen.findByText(/could not be read just now/)).toBeTruthy();
      for (const [i, wait] of HELD_RETRIES_MS.entries()) {
        await act(() => vi.advanceTimersByTimeAsync(wait + 100));
        await waitFor(() => expect(mock.callsTo("GET", "/api/sync/slots")).toHaveLength(i + 2));
      }
      await act(() => vi.advanceTimersByTimeAsync(120_000));
      expect(mock.callsTo("GET", "/api/sync/slots")).toHaveLength(1 + HELD_RETRIES_MS.length);
    } finally {
      vi.useRealTimers();
    }
  });

  it("asks for the list again after a decision that failed", async () => {
    const mock = synced();
    mock.server.hold(mockHeldSlot("a", "recovery"));
    const { user, dialog } = await decide("New recovery code");
    const before = mock.callsTo("GET", "/api/sync/slots").length;
    mock.overrides.push((_, url) => (url === "/api/sync/slots/confirm" ? new Response('{"error":"x","reason":"VAULT_STORAGE"}', { status: 500 }) : null));
    await user.type(within(dialog).getByLabelText("Master passphrase on this computer"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Yes, take it over" }));
    await waitFor(() => expect(mock.callsTo("GET", "/api/sync/slots").length).toBeGreaterThan(before));
    expect(within(dialog).getByLabelText<HTMLInputElement>("Master passphrase on this computer").value).toBe("");
  });

  it("says that a change is gone, and does not offer an impossible one", async () => {
    const mock = synced();
    mock.server.hold(mockHeldSlot("a", "unknown", { possible: false }));
    mock.server.hold(mockHeldSlot("b", "recovery"));
    const { user, dialog } = await decide("New recovery code");
    expect(mock.server.held).toHaveLength(2);
    mock.server.held = [];
    await user.type(within(dialog).getByLabelText("Master passphrase on this computer"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Yes, take it over" }));
    await waitFor(() => expect(formError()).toMatch(/no longer waiting/));
  });

  it("does not offer what cannot be taken over, nor anything on a removed computer", async () => {
    const mock = synced();
    mock.server.sync = { ...SYNCED, state: "PAUSED", problem: "REMOVED" };
    mock.server.hold(mockHeldSlot("a", "unknown", { possible: false }));
    mock.server.hold(mockHeldSlot("b", "recovery"));
    const { dialog } = await openSync();
    const button = await within(dialog).findByRole<HTMLButtonElement>("button", { name: /^Decide/ });
    expect(button.disabled).toBe(true);
    expect(within(dialog).getByText(/cannot be taken over on this computer/)).toBeTruthy();
  });
});

describe("a new master passphrase at the unlock", () => {
  it("is announced on the lock screen, also after a lock in this tab, and said once it applies", async () => {
    const mock = synced();
    mock.server.waitingMaster = { keyFile: false };
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Lock" }));
    expect(await screen.findByText(/If you type the new one here, it applies on this computer too/)).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    mock.server.masterAtUnlock = "TAKEN_OVER";
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitForVault();
    await waitFor(() => expect(toasts().join()).toMatch(/now applies here too/));
  });

  it("offers its key file, without demanding it for the former one", async () => {
    const mock = installMock({ initial: "locked" });
    mock.server.waitingMaster = { keyFile: true };
    const user = userEvent.setup();
    renderApp();
    expect(await screen.findByLabelText("Key file of the new master passphrase")).toBeTruthy();
    expect(screen.getByText(/Leave it empty if you type the former one/)).toBeTruthy();
    expect(screen.queryByText(/This vault is protected with a key file/)).toBeNull();
    await user.type(screen.getByLabelText("Master passphrase"), NEW);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitFor(() => expect(formError()).toMatch(/choose the key file that belongs to it/));
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitForVault();
  });

  it("goes on using the key file given at the start for the former one", async () => {
    const mock = installMock({ keyFile: "preloaded" });
    mock.server.waitingMaster = { keyFile: true };
    const user = userEvent.setup();
    renderApp();
    const picker = await screen.findByLabelText("Key file of the new master passphrase");
    await user.upload(picker, new File([DEV_KEY_FILE.replace(/[A-Z2-7]{4}/, "AAAA")], "other.key"));
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitFor(() => expect(formError()).not.toBeNull());
    expect(screen.getByLabelText("Key file of the new master passphrase"), "it may be left empty again").toBeTruthy();
    expect(screen.getByLabelText<HTMLInputElement>("Master passphrase").value, "only the key file was wrong").toBe(SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitForVault();
  });

  it("asks for this vault's own key file if the one given at the start was wrong", async () => {
    const mock = installMock({ keyFile: "preloaded" });
    mock.server.waitingMaster = { keyFile: true };
    let first = true;
    mock.overrides.push((_, url) => {
      if (url !== "/api/unlock" || !first) return null;
      first = false;
      return new Response('{"error":"Wrong key file","reason":"WRONG_KEY_FILE"}', { status: 401 });
    });
    const user = userEvent.setup();
    renderApp();
    await screen.findByLabelText("Key file of the new master passphrase");
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await user.upload(await screen.findByLabelText("Key file"), new File([DEV_KEY_FILE], "vault.key"));
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitForVault();
  });

  it("says so also when nothing else is in the list", async () => {
    synced().server.masterAtUnlock = "WAITS";
    renderApp();
    await waitForVault();
    expect(await screen.findByText(/still asks for the former one/)).toBeTruthy();
  });

  it("says that the former one is still asked for while the change waits", async () => {
    const mock = synced();
    mock.server.masterAtUnlock = "WAITS";
    mock.server.hold(mockHeldSlot("a", "master"), { master: NEW });
    renderApp();
    await waitForVault();
    expect(await screen.findByText(/still asks for the former one/)).toBeTruthy();
  });
});

it("speaks German", async () => {
  synced().server.hold(mockHeldSlot("a", "master"));
  const { user, dialog } = await openSync();
  await act(() => setLanguage("de"));
  expect(await within(dialog).findByText("Neues Master-Passwort")).toBeTruthy();
  await user.click(within(dialog).getByRole("button", { name: /^Entscheiden/ }));
  expect(await screen.findByRole("dialog", { name: "Waren Sie das?" })).toBeTruthy();
});

describe("removing another computer", () => {
  async function openRemove() {
    const opened = await openSync();
    await opened.user.click(await screen.findByRole("button", { name: "Remove from the sync: iMac, 77aa01ab" }));
    return { user: opened.user, dialog: await screen.findByRole("dialog", { name: "Remove a computer from the sync?" }) };
  }

  it("asks for the master passphrase, says what stays there, and shows the list without it", async () => {
    const mock = synced();
    const { user, dialog } = await openRemove();
    expect(within(dialog).getByText(/iMac then stops syncing for good/)).toBeTruthy();
    expect(within(dialog).getByText(/Could someone else use that computer/)).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    const input = within(dialog).getByLabelText("Master passphrase on this computer");
    await user.click(within(dialog).getByRole("button", { name: "Remove" }));
    expect(formError()).toBe("Enter your current master passphrase.");
    await user.type(input, "wrong{Enter}");
    await waitFor(() => expect(formError()).toMatch(/wrong/i));
    expect(mock.server.syncDevices).toHaveLength(1);
    await user.type(input, `${SAMPLE_MASTER}{Enter}`);
    await waitFor(() => expect(mock.server.syncDevices).toHaveLength(0));
    const main = await screen.findByRole("dialog", { name: "Sync" });
    await within(main).findByText("MacBook");
    expect(within(main).queryByText("iMac")).toBeNull();
    const frame = parseSecretFrame(mock.callsTo("POST", "/api/sync/devices/remove").at(-1)!.body, 5);
    expect([text(frame[2]!), text(frame[3]!), text(frame[4]!)]).toEqual([SAMPLE_MASTER, "77aa01ab", ""]);
  });

  it("offers to remove it anyway only after the app said that changes may be missing", async () => {
    const mock = synced();
    mock.server.syncIncomplete = true;
    const { user, dialog } = await openRemove();
    expect(within(dialog).queryByRole("button", { name: "Remove anyway" })).toBeNull();
    const input = within(dialog).getByLabelText("Master passphrase on this computer");
    await user.type(input, `${SAMPLE_MASTER}{Enter}`);
    await waitFor(() => expect(formError()).toMatch(/may not have arrived here yet/));
    expect(mock.server.syncDevices).toHaveLength(1);
    await user.type(input, SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Remove anyway" }));
    await waitFor(() => expect(mock.server.syncDevices).toHaveLength(0));
  });

  it("is not offered for this computer", async () => {
    synced();
    const { dialog } = await openSync();
    await within(dialog).findByText("iMac");
    expect(within(dialog).getAllByRole("button", { name: /^Remove from the sync/ })).toHaveLength(1);
  });

  it("is not offered once this computer was removed itself", async () => {
    const mock = synced();
    mock.server.sync = { ...SYNCED, state: "PAUSED", problem: "REMOVED" };
    const { dialog } = await openSync();
    await within(dialog).findByText("iMac");
    expect(within(dialog).queryByRole("button", { name: /^Remove from the sync/ })).toBeNull();
  });

  it("shows the list anew after the app said that the computer is gone", async () => {
    const mock = synced();
    const { user, dialog } = await openRemove();
    mock.server.syncDevices = [];
    await user.type(within(dialog).getByLabelText("Master passphrase on this computer"), `${SAMPLE_MASTER}{Enter}`);
    await waitFor(() => expect(formError()).toMatch(/not in the sync any more/));
    await user.click(within(dialog).getByRole("button", { name: "Back" }));
    const main = await screen.findByRole("dialog", { name: "Sync" });
    await within(main).findByText("MacBook");
    expect(within(main).queryByText("iMac")).toBeNull();
  });
});

describe("the other computers", () => {
  const DAY = 86_400_000;
  const ago = (days: number) => new Date(Date.now() - days * DAY).toISOString();
  const IMAC = { id: "77aa01ab", label: "iMac", added: ago(100), heard: ago(1), file: "TAKEN_IN" };

  it("are listed with the time of their latest state, and nothing more while all is well", async () => {
    synced();
    const { dialog } = await openSync();
    expect(await within(dialog).findByText(/^latest state from .*, by its clock$/)).toBeTruthy();
    expect(within(dialog).queryByText(/under its name|14 days|Taken in from other computers/)).toBeNull();
  });

  it("have what is wrong with their file, also with what a newer version says", async () => {
    synced().server.syncDevices = [
      { ...IMAC, file: "MISSING" },
      { ...IMAC, id: "00000002", label: "NAS", file: "SOMETHING_NEW" },
    ];
    const { dialog } = await openSync();
    expect(await within(dialog).findByText(/No file under its name/)).toBeTruthy();
    expect(within(dialog).getByText(/could not be taken in/)).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
  });

  it("have a warning after 14 days of silence, with its own words if no state is on record", async () => {
    synced().server.syncDevices = [
      { ...IMAC, heard: ago(15) },
      { ...IMAC, id: "00000002", label: "NAS", heard: null },
      { ...IMAC, id: "00000003", label: "New", heard: null, added: ago(1) },
    ];
    const { dialog } = await openSync();
    expect(await within(dialog).findAllByText(/more than 14 days/)).toHaveLength(1);
    expect(within(dialog).getAllByText("no state of it on record here")).toHaveLength(2);
    expect(within(dialog).getAllByText(/^If this computer is in use/)).toHaveLength(1);
  });

  it("have no such warning before a sync looked", async () => {
    const mock = synced();
    mock.server.sync = { ...SYNCED, state: "SYNCING", complete: null };
    mock.server.syncDevices = [{ ...IMAC, heard: ago(15), file: null }];
    const { dialog } = await openSync();
    await within(dialog).findByText("iMac");
    expect(within(dialog).queryByText(/14 days/)).toBeNull();
    await another(mock, "2026-12-31T10:01:00Z");
    expect(await within(dialog).findByText("Up to date")).toBeTruthy();
    expect(within(dialog).queryByText(/14 days/), "the time shown is from before that sync").toBeNull();
  });

  it("never have a time that has not come yet", async () => {
    synced().server.syncDevices = [{ ...IMAC, heard: "2999-01-01T00:00:00Z" }];
    const { dialog } = await openSync();
    await within(dialog).findByText(/^latest state from/);
    expect(within(dialog).queryByText(/2999/)).toBeNull();
  });

  it("are named with what was taken in, without saying who changed it", async () => {
    const mock = synced();
    mock.server.syncOtherKey = true;
    mock.server.syncBrought = [
      { at: ago(0), from: [{ id: "77aa01ab", label: "iMac" }, { id: "00000009", label: null }], added: 2, updated: 0, removed: 1, copies: 1, settings: ["browserAccess"] },
      { at: ago(0), from: [], added: 0, updated: 3, removed: 0, copies: 0, settings: [] },
    ];
    const { dialog } = await openSync();
    expect(await within(dialog).findByText("Taken in from other computers")).toBeTruthy();
    const items = within(dialog).getAllByRole("listitem").map((li) => li.textContent);
    expect(items).toContainEqual(expect.stringMatching(/^2 new, 1 deleted, 1 changed on two computers, both versions kept, settings .*with the files of iMac and Computer without a name \(00000009\)$/));
    expect(items).toContainEqual(expect.stringMatching(/^3 changed /));
    expect(within(dialog).getByText(/seem to be made with another key/)).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
  });

  /** What a poll of the state does. */
  async function another(mock: Mock, complete: string, state: "SYNCED" | "SYNCING" = "SYNCED") {
    mock.server.sync = { ...SYNCED, complete, state };
    const before = mock.callsTo("GET", "/api/state").length;
    await act(async () => void document.dispatchEvent(new Event("visibilitychange")));
    await waitFor(() => expect(mock.callsTo("GET", "/api/state").length).toBeGreaterThan(before));
  }

  it("are asked for again once after the sync that the user asked for, not after others", async () => {
    const mock = synced();
    const { user, dialog } = await openSync();
    await within(dialog).findByText("iMac");
    await another(mock, "2026-12-31T10:00:30Z");
    expect(mock.callsTo("GET", "/api/sync"), "a sync in the background").toHaveLength(1);
    await user.click(within(dialog).getByRole("button", { name: "Sync now" }));
    await another(mock, "2026-12-31T10:00:45Z", "SYNCING"); // the end of an earlier one; the one asked for follows
    expect(mock.callsTo("GET", "/api/sync")).toHaveLength(1);
    mock.server.syncDevices = [{ ...IMAC, file: "MISSING" }];
    await another(mock, "2026-12-31T10:01:00Z");
    expect(await within(dialog).findByText(/No file under its name/)).toBeTruthy();
    await another(mock, "2026-12-31T10:01:30Z");
    expect(mock.callsTo("GET", "/api/sync")).toHaveLength(2);
  });

  it("are shown although the next sync has begun before the answer came", async () => {
    const mock = synced();
    const { user, dialog } = await openSync();
    await user.click(await within(dialog).findByRole("button", { name: "Sync now" }));
    await waitFor(() => expect(mock.callsTo("POST", "/api/sync/now")).toHaveLength(1));
    const fresh = { folder: "/home/me/Dropbox", exchange: "family", label: "MacBook", devices: [{ ...IMAC, self: false, file: "MISSING" }], vaultCopiedBy: null, otherKey: false, pausing: [], brought: [] };
    let answer: () => void = () => undefined;
    mock.overrides.push((method, url) => (method === "GET" && url === "/api/sync" ? new Promise((resolve) => (answer = () => resolve(new Response(JSON.stringify(fresh), { status: 200, headers: { "Content-Type": "application/json" } })))) : null));
    await another(mock, "2026-12-31T10:01:00Z");
    await waitFor(() => expect(mock.callsTo("GET", "/api/sync")).toHaveLength(2));
    await another(mock, "2026-12-31T10:01:00Z", "SYNCING");
    await act(async () => answer());
    expect(await within(dialog).findByText(/No file under its name/)).toBeTruthy();
  });

  it("stay as they were if that fails, and the view too", async () => {
    const mock = synced();
    const { user, dialog } = await openSync();
    await user.click(await within(dialog).findByRole("button", { name: "Sync now" }));
    await waitFor(() => expect(mock.callsTo("POST", "/api/sync/now")).toHaveLength(1));
    await user.click(within(dialog).getByRole("button", { name: /^Remove from the sync/ }));
    const remove = await screen.findByRole("dialog", { name: "Remove a computer from the sync?" });
    await user.type(within(remove).getByLabelText("Master passphrase on this computer"), "half");
    mock.overrides.push((method, url) => (method === "GET" && url === "/api/sync" ? new Response("{}", { status: 500 }) : null));
    await another(mock, "2026-12-31T10:01:00Z");
    await waitFor(() => expect(mock.callsTo("GET", "/api/sync")).toHaveLength(2));
    expect(within(remove).getByLabelText<HTMLInputElement>("Master passphrase on this computer").value).toBe("half");
  });

  it("are not asked for by a sync long after the request", async () => {
    const mock = synced();
    const { user, dialog } = await openSync();
    await user.click(await within(dialog).findByRole("button", { name: "Sync now" }));
    await waitFor(() => expect(mock.callsTo("POST", "/api/sync/now")).toHaveLength(1));
    const later = Date.now() + 61_000;
    const clock = vi.spyOn(Date, "now").mockImplementation(() => later);
    try {
      await another(mock, "2026-12-31T10:05:00Z");
      expect(mock.callsTo("GET", "/api/sync")).toHaveLength(1);
    } finally {
      clock.mockRestore();
    }
  });
});
