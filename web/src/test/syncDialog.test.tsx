// @vitest-environment jsdom
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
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

  it("keeps the own recovery code or master passphrase in a conflict", async () => {
    const mock = synced();
    mock.server.hold(mockHeldSlot("a", "recovery", { conflict: true }));
    mock.server.hold(mockHeldSlot("b", "master", { conflict: true }), { master: NEW });
    const { user, dialog } = await decide("New recovery code");
    expect(within(dialog).getByText(/Choose which one stays/)).toBeTruthy();
    await user.type(within(dialog).getByLabelText("Master passphrase on this computer"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Keep the one of this computer" }));
    await waitFor(() => expect(mock.server.held).toHaveLength(1));

    await user.click(await screen.findByRole("button", { name: "Decide: New master passphrase" }));
    const next = await screen.findByRole("dialog", { name: "Was this you?" });
    await user.type(within(next).getByLabelText("New master passphrase"), "half typed");
    await user.click(within(next).getByRole("button", { name: "Keep the one of this computer" }));
    const own = within(next).getByLabelText<HTMLInputElement>("Master passphrase on this computer");
    expect(own.value).toBe("");
    await user.type(own, SAMPLE_MASTER);
    await user.click(within(next).getByRole("button", { name: "Keep the one of this computer" }));
    await waitFor(() => expect(mock.server.held).toHaveLength(0));
    expect(mock.callsTo("POST", "/api/sync/slots/keep")).toHaveLength(2);
    expect(mock.callsTo("POST", "/api/sync/slots/master")).toHaveLength(0);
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
    expect(await screen.findByText(/You can already type the new one\.$/)).toBeTruthy();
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
    expect(await screen.findByText(/with its key file/)).toBeTruthy();
    expect(screen.getByLabelText("Key file")).toBeTruthy();
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitForVault();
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
