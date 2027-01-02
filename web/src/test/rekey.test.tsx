// @vitest-environment jsdom
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { PUBLISHED_POLL_MS } from "../components/RekeyDialog";
import { POLL_MS } from "../lib/slowRequest";
import { parseSecretFrame } from "../lib/secretFrame";
import { axeViolations } from "./axe";
import { confirmRecoveryCode, formError, installMock, renderApp, SAMPLE_MASTER, text, waitForVault } from "./harness";

const NEW_MASTER = "a much better passphrase";

async function openRekey() {
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await user.click(screen.getByRole("button", { name: /Security/ }));
  const security = await screen.findByRole("dialog", { name: "Security" });
  await user.click(within(security).getByRole("button", { name: "Something leaked…" }));
  const dialog = await screen.findByRole("dialog", { name: "Something leaked?" });
  return { user, dialog };
}

async function fillForm(user: ReturnType<typeof userEvent.setup>, dialog: HTMLElement, master = SAMPLE_MASTER, next = NEW_MASTER) {
  await user.type(within(dialog).getByLabelText("Current master passphrase"), master);
  await user.type(within(dialog).getByLabelText("New master passphrase"), next);
  await user.type(within(dialog).getByLabelText("Repeat new master passphrase"), next);
  await user.click(within(dialog).getByRole("button", { name: "Continue to the new recovery code" }));
}

describe("re-key", () => {
  it("only a seen secret: points to the master change and a new recovery code", async () => {
    installMock();
    const { user, dialog } = await openRekey();
    await user.click(within(dialog).getByRole("radio", { name: /Only my master passphrase/ }));
    expect(within(dialog).getByText(/replacing what was seen is enough/)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    const security = await screen.findByRole("dialog", { name: "Change master passphrase" });
    expect(within(security).getByLabelText("New master passphrase")).toBeTruthy();
  });

  it("re-keys with the same fields for the offer and the commit, then shows the rotation list", async () => {
    const mock = installMock();
    mock.server.dir.current.setOldCopies(["/vaults/backups/vault-2026-12-01.db"]);
    const { user, dialog } = await openRekey();
    const proceed = within(dialog).getByRole("button", { name: "Continue" }) as HTMLButtonElement;
    expect(proceed.disabled).toBe(true);
    await user.click(within(dialog).getByRole("radio", { name: /A copy of the vault file may be elsewhere/ }));
    await user.click(within(dialog).getByRole("button", { name: "Continue" }));
    expect(within(dialog).getByText(/still opens with the secrets of its time/)).toBeTruthy();

    // the same master is refused before anything is sent
    await fillForm(user, dialog, SAMPLE_MASTER, SAMPLE_MASTER);
    await waitFor(() => expect(formError()).toMatch(/needs a new master passphrase/));
    expect(mock.callsTo("POST", "/api/vault/rekey/new")).toHaveLength(0);
    for (const label of ["Current master passphrase", "New master passphrase", "Repeat new master passphrase"]) {
      await user.clear(within(dialog).getByLabelText(label));
    }
    await fillForm(user, dialog);
    const code = await confirmRecoveryCode(user);

    await screen.findByRole("dialog", { name: "Vault re-keyed" });
    const [offer] = mock.callsTo("POST", "/api/vault/rekey/new").map((c) => parseSecretFrame(c.body, 7).map(text));
    expect(offer).toEqual(["\u0001", "", SAMPLE_MASTER, "\u0000", "", NEW_MASTER, "\u0000"]);
    const [commit] = mock.callsTo("POST", "/api/vault/rekey").map((c) => parseSecretFrame(c.body, 9).map(text));
    expect(commit!.slice(0, 7)).toEqual(offer);
    const groups = code.slice(6).split("-");
    expect(groups).toContain(commit![7]);
    expect(groups).toContain(commit![8]);
    expect(mock.server.dir.current.currentRecoveryCode()).toBe(code);
    expect(screen.getByText(/entries were readable with the former key/)).toBeTruthy();
    expect(screen.getByText("/vaults/backups/vault-2026-12-01.db")).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "Make a backup now" }));
    await screen.findByText(/Backup saved:/);
    await user.click(screen.getByRole("button", { name: "Open the rotation list" }));
    await screen.findByRole("dialog", { name: "Rotation list" });
    await screen.findByRole("list", { name: "Open entries" });
  });

  it("asks for consent before passkeys and devices are removed", async () => {
    const mock = installMock();
    mock.server.dir.current.otherSlots = { passkeys: 1, devices: 1 };
    const { user, dialog } = await openRekey();
    await user.click(within(dialog).getByRole("radio", { name: /A copy of the vault file may be elsewhere/ }));
    await user.click(within(dialog).getByRole("button", { name: "Continue" }));
    await fillForm(user, dialog);
    await waitFor(() => expect(formError()).toBe("Confirm that the passkeys and devices are removed."));
    expect(mock.callsTo("POST", "/api/vault/rekey/new")).toHaveLength(0);
    await user.click(within(dialog).getByRole("checkbox", { name: "Remove these passkeys and devices" }));
    await user.click(within(dialog).getByRole("button", { name: "Continue to the new recovery code" }));
    await confirmRecoveryCode(user);
    await screen.findByText("1 passkey(s) and 1 device(s) no longer open the vault.");
    const [frame] = mock.callsTo("POST", "/api/vault/rekey").map((c) => parseSecretFrame(c.body, 9).map(text));
    expect(frame![6]).toBe("\u0001");
  });

  it("a wrong current master is reported at its field and nothing is offered", async () => {
    installMock();
    const { user, dialog } = await openRekey();
    await user.click(within(dialog).getByRole("radio", { name: /A copy of the vault file may be elsewhere/ }));
    await user.click(within(dialog).getByRole("button", { name: "Continue" }));
    await fillForm(user, dialog, "not the master");
    await waitFor(() => expect(formError()).toBe("The master passphrase is wrong."));
    expect(screen.queryByRole("button", { name: "I have written it down" })).toBeNull();
  });
});

describe("a re-key that takes longer than a request", () => {
  const JOB = "ab".repeat(16);
  const answer = (value: object, status = 200) => new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });

  async function commit(answers: (method: string, url: string) => Response | null) {
    const mock = installMock();
    const { user, dialog } = await openRekey();
    await user.click(within(dialog).getByRole("radio", { name: /A copy of the vault file may be elsewhere/ }));
    await user.click(within(dialog).getByRole("button", { name: "Continue" }));
    await fillForm(user, dialog);
    mock.overrides.push((method, url) => (url.startsWith("/api/vault/rekey") && !url.endsWith("/new") ? answers(method, url) : null));
    await confirmRecoveryCode(user);
    return { mock, user };
  }

  it("is asked for until it has ended", async () => {
    const { mock } = await commit((method) => (method === "POST" ? answer({ result: "RUNNING", job: JOB }, 202)
      : answer({ since: "2026-12-12T10:00:00Z", open: 3, removedPasskeys: 0, removedDevices: 0, recoverySequence: 2 })));
    await screen.findByRole("dialog", { name: "Vault re-keyed" }, { timeout: 3 * POLL_MS });
    expect(mock.callsTo("GET", `/api/vault/rekey/${JOB}`)).toHaveLength(1);
  }, 20_000);

  it.each([
    ["no answer", () => { throw new TypeError("Failed to fetch"); }],
    ["the code was used by the first of two", () => answer({ error: "x", reason: "RECOVERY_CODE_EXPIRED" }, 409)],
    ["an error after the commit, maybe", () => answer({ error: "x", reason: "VAULT_STORAGE" }, 500)],
  ])("never has the user destroy the new sheet when nobody knows what became of it: %s", async (_, fails) => {
    const { user } = await commit((method) => (method === "POST" ? fails() : null));
    const dialog = await screen.findByRole("dialog", { name: "Was the vault re-keyed?" });
    expect(within(dialog).getByRole("alert").textContent).toMatch(/Destroy no recovery sheet yet/);
    expect(document.body.textContent).not.toMatch(/Nothing was saved/);
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    await user.click(within(dialog).getByRole("button", { name: "Lock the vault" }));
    await screen.findByRole("button", { name: "Unlock" });
    expect(screen.getByText(/^It is not known whether this vault was re-keyed/)).toBeTruthy();
  });

  it("is told on the lock screen if the vault is locked from elsewhere meanwhile", async () => {
    const { mock } = await commit(() => answer({ result: "RUNNING", job: JOB }, 202));
    await waitFor(() => expect(mock.callsTo("POST", "/api/vault/rekey")).toHaveLength(1));
    mock.server.dir.current.lock();
    act(() => void window.dispatchEvent(new Event("focus")));
    expect(await screen.findByText(/^It is not known whether this vault was re-keyed/, {}, { timeout: 3 * POLL_MS })).toBeTruthy();
  }, 20_000);

  it("says that nothing was changed if the app says so", async () => {
    await commit((method) => (method === "POST" ? answer({ result: "RUNNING", job: JOB }, 202) : answer({ error: "x", reason: "RECOVERY_CODE_NOT_SAVED" }, 500)));
    await waitFor(() => expect(formError()).toMatch(/could not be saved/), { timeout: 3 * POLL_MS });
    expect(screen.getByRole("dialog", { name: "Something leaked?" })).toBeTruthy();
  }, 20_000);
});

describe("re-key of a vault that syncs", () => {
  const SYNCED = { state: "SYNCED", problem: null, complete: "2026-12-31T10:00:00Z", waiting: false } as const;

  async function openForm(mock: ReturnType<typeof installMock>) {
    const { user, dialog } = await openRekey();
    await user.click(within(dialog).getByRole("radio", { name: /A copy of the vault file may be elsewhere/ }));
    await user.click(within(dialog).getByRole("button", { name: "Continue" }));
    await waitFor(() => expect(mock.callsTo("GET", "/api/sync")).toHaveLength(1));
    return { user, dialog };
  }

  it("says what it means for the other computers, and whose changes may be missing", async () => {
    const mock = installMock();
    mock.server.sync = SYNCED;
    mock.server.syncDevices = [{ ...mock.server.syncDevices[0]! }, { ...mock.server.syncDevices[0]!, id: "5c10d2e4", label: "Old\u202Elaptop", file: "MISSING" }];
    const { dialog } = await openForm(mock);
    expect(within(dialog).getByText(/take in no more changes until you take the re-keyed vault over/)).toBeTruthy();
    expect(await within(dialog).findByText("Not everything of these computers has been taken in: Old?laptop")).toBeTruthy();
    expect(within(dialog).getByText(/never used for this vault, on any computer/)).toBeTruthy();
    expect(within(dialog).queryByText(/already has another key/)).toBeNull();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
  });

  it.each([["OTHER_KEY", /already has another key/], ["REMOVED", /the others will not hear of this re-key/], ["LEAVING", /the others will not hear of this re-key/]])("warns before when the sync is paused: %s", async (problem, text) => {
    const mock = installMock();
    mock.server.sync = { ...SYNCED, state: "PAUSED", problem };
    const { dialog } = await openForm(mock);
    expect(within(dialog).getByText(text)).toBeTruthy();
  });

  it("says that the folder does not have it yet, why, and when it has", async () => {
    const mock = installMock();
    mock.server.sync = SYNCED;
    const { user, dialog } = await openForm(mock);
    await fillForm(user, dialog);
    mock.server.sync = { ...SYNCED, state: "PAUSED", problem: "NO_FOLDER", waiting: true };
    await confirmRecoveryCode(user);
    const done = await screen.findByRole("dialog", { name: "Vault re-keyed" });
    expect(await within(done).findByText(/is not in the sync folder yet.*The sync folder cannot be opened/)).toBeTruthy();
    expect(within(done).getByText(/On each other computer, open Sync/)).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
    mock.server.sync = SYNCED;
    expect(await within(done).findByText(/^The re-keyed vault is in the sync folder/, {}, { timeout: 3 * PUBLISHED_POLL_MS })).toBeTruthy();
  }, 20_000);

  it("does not call it in the folder by what it knew from before", async () => {
    const mock = installMock();
    mock.server.sync = SYNCED;
    const { user, dialog } = await openForm(mock);
    await fillForm(user, dialog);
    let refused = 0;
    mock.overrides.push((_, url) => (url === "/api/state" && mock.callsTo("POST", "/api/vault/rekey").length > 0 && refused++ < 1 ? new Response("{}", { status: 429 }) : null));
    await confirmRecoveryCode(user);
    const done = await screen.findByRole("dialog", { name: "Vault re-keyed" });
    await waitFor(() => expect(refused).toBe(1));
    expect(within(done).getByText(/is not in the sync folder yet/)).toBeTruthy();
    expect(within(done).queryByText(/is in the sync folder\./)).toBeNull();
    expect(await within(done).findByText(/^The re-keyed vault is in the sync folder/, {}, { timeout: 3 * PUBLISHED_POLL_MS })).toBeTruthy();
  }, 20_000);

  it("shows a master passphrase that was used before at its field", async () => {
    const mock = installMock();
    mock.server.sync = SYNCED;
    mock.overrides.push((_, url) => (url === "/api/vault/rekey/new" ? new Response('{"error":"x","reason":"REKEY_FORMER_MASTER"}', { status: 409 }) : null));
    const { user, dialog } = await openForm(mock);
    await fillForm(user, dialog);
    await waitFor(() => expect(formError()).toMatch(/used for this vault before/));
    await waitFor(() => expect(document.activeElement).toBe(within(dialog).getByLabelText("New master passphrase")));
  });

  it("says nothing of it for a vault that does not sync", async () => {
    installMock();
    const { user, dialog } = await openRekey();
    await user.click(within(dialog).getByRole("radio", { name: /A copy of the vault file may be elsewhere/ }));
    await user.click(within(dialog).getByRole("button", { name: "Continue" }));
    expect(within(dialog).queryByText("Your other computers")).toBeNull();
  });
});

describe("rotation list", () => {
  async function rekeyed() {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const offer = vault.offerRekey("", SAMPLE_MASTER, NEW_MASTER, false);
    const groups = offer.code.slice(6).split("-");
    vault.rekey("", SAMPLE_MASTER, null, NEW_MASTER, false, groups[offer.groups[0] - 1]!, groups[offer.groups[1] - 1]!);
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    return { mock, user };
  }

  it("shows the banner, rotates, checks off and deletes with a confirmation", async () => {
    const { mock, user } = await rekeyed();
    const banner = await screen.findByRole("region", { name: "Rotation list" });
    expect(banner.textContent).toMatch(/passwords from before the re-key are still to be changed/);
    await user.click(within(banner).getByRole("button", { name: "Rotation list" }));
    const dialog = await screen.findByRole("dialog", { name: "Rotation list" });
    await within(dialog).findByRole("list", { name: "Open entries" });

    await user.click(within(dialog).getByRole("button", { name: "Rotate the password of github.com" }));
    await waitFor(() => expect(mock.callsTo("POST", `/api/entries/${mock.server.dir.current.idOf("github.com")}/rotate`)).toHaveLength(1));
    await within(dialog).findByText("Rotated in the vault: now change it at the site");

    await user.click(within(dialog).getByRole("button", { name: "github.com: changed at the site" }));
    await waitFor(() => expect(within(dialog).queryByRole("button", { name: "github.com: changed at the site" })).toBeNull());

    await user.click(within(dialog).getByRole("button", { name: "Bank is no longer used" }));
    expect(mock.callsTo("DELETE", `/api/entries/${mock.server.dir.current.idOf("Bank")}`)).toHaveLength(0);
    await user.click(within(dialog).getByRole("button", { name: "Delete for good" }));
    await waitFor(() => expect(within(dialog).queryByText("Bank")).toBeNull());
  });

  it("forgets the passwords from before the re-key only after the list is empty and a confirmation", async () => {
    const { mock, user } = await rekeyed();
    const vault = mock.server.dir.current;
    for (const item of vault.rotationList().items) vault.rotationDone(item.id);
    await user.click(await screen.findByRole("button", { name: "Rotation list" }));
    const dialog = await screen.findByRole("dialog", { name: "Rotation list" });
    await within(dialog).findByText("Every entry is checked off.");
    await user.click(within(dialog).getByRole("button", { name: "Forget passwords from before the re-key…" }));
    expect(mock.callsTo("POST", "/api/rotation/forget")).toHaveLength(0);
    await user.click(within(dialog).getByRole("button", { name: "Remove them for good" }));
    expect((await within(dialog).findByRole("alert")).textContent).toMatch(/master passphrase/i);
    expect(mock.callsTo("POST", "/api/rotation/forget")).toHaveLength(0);
    await user.type(within(dialog).getByLabelText("Current master passphrase"), "wrong passphrase!!");
    await user.click(within(dialog).getByRole("button", { name: "Remove them for good" }));
    await waitFor(() => expect(within(dialog).getByRole("alert").textContent).toMatch(/wrong/i));
    await user.clear(within(dialog).getByLabelText("Current master passphrase"));
    await user.type(within(dialog).getByLabelText("Current master passphrase"), NEW_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Remove them for good" }));
    await within(dialog).findByText(/previous passwords removed; the rotation list is closed/);
    await waitFor(() => expect(screen.queryByRole("region", { name: "Rotation list" })).toBeNull());
  });
});
