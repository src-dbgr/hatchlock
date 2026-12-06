// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { parseSecretFrame } from "../lib/secretFrame";
import {
  confirmRecoveryCode,
  formError,
  installMock,
  renderApp,
  SAMPLE_MASTER,
  shownRecoveryCode,
  text,
  toasts,
  waitForVault,
} from "./harness";

/** A new master passphrase the strength meter accepts. */
const NEW_MASTER = "quarry-tundra-velvet-oboe-lantern-mosaic";

const typeMasterTwice = async (user: ReturnType<typeof userEvent.setup>, first: string, second: string, value: string) => {
  await user.type(screen.getByLabelText(first), value);
  await user.type(screen.getByLabelText(second), value);
};

describe("recovery code: a new vault", () => {
  it("is created only with its recovery code, after two groups were typed back", async () => {
    const mock = installMock({ initial: "uninitialized" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Create vault/ });
    await typeMasterTwice(user, "Master passphrase", "Repeat master passphrase", NEW_MASTER);
    await user.click(screen.getByRole("button", { name: "Next: your recovery code" }));

    await screen.findByRole("heading", { name: "Your recovery code" });
    expect(document.body.textContent).toContain("this code is the only way back into this vault");
    expect(document.body.textContent).toContain("not in a photo, a note app, a cloud document or an e-mail");
    expect(shownRecoveryCode()).toHaveLength(11);
    expect(screen.getByRole("button", { name: "Print" })).toBeTruthy();
    expect(mock.callsTo("POST", "/api/vault")).toHaveLength(0);

    // wrong groups: nothing is created, the user may look again
    await confirmRecoveryCode(user, { wrong: true });
    await waitFor(() => expect(formError()).toMatch(/^.*These do not match groups \d+ and \d+ of the code/));
    expect(mock.server.dir.current.state).toBe("UNINITIALIZED");
    await user.click(screen.getByRole("button", { name: "Show the code again" }));
    const code = await confirmRecoveryCode(user);
    await waitForVault();
    expect(mock.server.dir.current.currentRecoveryCode()).toBe(code);
    const calls = mock.callsTo("POST", "/api/vault");
    expect(calls).toHaveLength(2);
    const [keyFile, master, first, second] = parseSecretFrame(calls[1]!.body, 4).map(text);
    expect([keyFile, master]).toEqual(["", NEW_MASTER]);
    expect(code).toContain(first!);
    expect(code).toContain(second!);
  });

  it("goes back to the master passphrase without creating anything", async () => {
    const mock = installMock({ initial: "uninitialized" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Create vault/ });
    await typeMasterTwice(user, "Master passphrase", "Repeat master passphrase", NEW_MASTER);
    await user.click(screen.getByRole("button", { name: "Next: your recovery code" }));
    await user.click(await screen.findByRole("button", { name: "Back" }));
    await screen.findByRole("heading", { name: /Create vault/ });
    expect(mock.callsTo("POST", "/api/vault")).toHaveLength(0);
    expect(mock.server.dir.current.state).toBe("UNINITIALIZED");
  });
});

describe("recovery code: the mandatory step", () => {
  it("keeps the vault closed until the code is created; Cancel locks it", async () => {
    const mock = installMock({ recoveryCode: "missing" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: "Create your recovery code" });
    expect(document.body.textContent).toContain("has no recovery code yet. It opens once you have created it.");
    expect(document.body.textContent).toContain("Print it, or write it on paper");
    expect(screen.queryByRole("button", { name: /Not now/ })).toBeNull();
    expect(mock.callsTo("GET", "/api/entries")).toHaveLength(0);

    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await screen.findByRole("heading", { name: /Unlock/ });
    expect(screen.getByText(/You can open the vault once you have created its recovery code/)).toBeTruthy();
    expect(mock.callsTo("POST", "/api/lock")).toHaveLength(1);

    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await screen.findByRole("heading", { name: "Create your recovery code" }); // again, at every unlock
    await user.click(screen.getByRole("button", { name: "Create my recovery code" }));
    const code = await confirmRecoveryCode(user);
    await waitForVault();
    expect(mock.server.dir.current.currentRecoveryCode()).toBe(code);
    expect(toasts()).toContain("Recovery code saved. Keep the sheet somewhere safe and offline.");
    expect(mock.callsTo("POST", "/api/slots/recovery/new")[0]!.body).toHaveLength(0); // no re-entry
  });

  it("opens read-only and says so when the code could not be saved", async () => {
    const mock = installMock({ recoveryCode: "missing" });
    mock.server.dir.current.failNextRecoveryCommit = true;
    const user = userEvent.setup();
    renderApp();
    await user.click(await screen.findByRole("button", { name: "Create my recovery code" }));
    await confirmRecoveryCode(user);
    await waitForVault();
    await waitFor(() => expect(toasts().join(" ")).toContain("was not stored and opens nothing"));
    const banner = screen.getByRole("region", { name: "Read-only vault" });
    expect(banner.textContent).toContain("could not be saved");
    expect(mock.server.dir.current.currentRecoveryCode()).toBeNull();
  });

  it("never keeps a read-only vault locked", async () => {
    installMock({ recoveryCode: "missing", readOnly: "NOT_WRITABLE" });
    renderApp();
    await waitForVault();
    const banner = screen.getByRole("region", { name: "Read-only vault" });
    expect(banner.textContent).toContain("This vault has no recovery code yet, and none can be created while it is read-only.");
  });
});

describe("recovery code: forgot the master passphrase", () => {
  async function openRecover() {
    const mock = installMock({ initial: "locked" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    await user.click(screen.getByRole("button", { name: "Forgot your master passphrase?" }));
    await screen.findByRole("heading", { name: "Forgot your master passphrase?" });
    return { mock, user };
  }

  it("sets a new master and a new code with the recovery code, saved together at the end", async () => {
    const { mock, user } = await openRecover();
    const vault = mock.server.dir.current;
    const old = vault.currentRecoveryCode()!;

    await user.type(screen.getByLabelText("Recovery code"), `${old.slice(0, 20)}U${old.slice(21)}`);
    await user.click(screen.getByRole("button", { name: "Continue" }));
    await waitFor(() => expect(formError()).toMatch(/U is not used in recovery codes; check group \d+\./));
    await user.clear(screen.getByLabelText("Recovery code"));
    await user.type(screen.getByLabelText("Recovery code"), "spmr1:" + "0".repeat(55));
    await user.click(screen.getByRole("button", { name: "Continue" }));
    await waitFor(() => expect(formError()).toMatch(/^This recovery code does not open this vault/));
    expect(vault.state).toBe("LOCKED");

    await user.clear(screen.getByLabelText("Recovery code"));
    await user.type(screen.getByLabelText("Recovery code"), old.slice(6).toLowerCase().replaceAll("-", " "));
    await user.click(screen.getByRole("button", { name: "Continue" }));
    await screen.findByRole("heading", { name: "Choose a new master passphrase" });
    expect(vault.state).toBe("RECOVERING");

    await typeMasterTwice(user, "New master passphrase", "Repeat new master passphrase", NEW_MASTER);
    await user.click(screen.getByRole("button", { name: "Next: your new recovery code" }));
    await screen.findByRole("heading", { name: "Your new recovery code" });
    expect(vault.currentRecoveryCode()).toBe(old); // not yet
    const next = await confirmRecoveryCode(user);
    await screen.findByRole("heading", { name: "Your vault is open again" });
    expect(vault.currentRecoveryCode()).toBe(next);
    expect(next).not.toBe(old);
    const [choice, keyText, master] = parseSecretFrame(mock.callsTo("POST", "/api/recover/finish")[0]!.body, 5).map(text);
    expect([choice, keyText, master]).toEqual(["\u0000", "", NEW_MASTER]);

    await user.click(screen.getByRole("button", { name: "Open the vault" }));
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /Lock/ }));
    await screen.findByRole("heading", { name: /Unlock/ });
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitFor(() => expect(formError()).toBe("Wrong master passphrase"));
  });

  it("changes nothing when cancelled", async () => {
    const { mock, user } = await openRecover();
    const vault = mock.server.dir.current;
    const old = vault.currentRecoveryCode()!;
    await user.type(screen.getByLabelText("Recovery code"), old);
    await user.click(screen.getByRole("button", { name: "Continue" }));
    await screen.findByRole("heading", { name: "Choose a new master passphrase" });
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await screen.findByRole("heading", { name: /Unlock/ });
    expect(screen.getByText("Nothing was changed. Your recovery code and master passphrase still work.")).toBeTruthy();
    expect(vault.state).toBe("LOCKED");
    expect(vault.currentRecoveryCode()).toBe(old);
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitForVault();
  });

  it("starts again after a reload in the middle of the flow", async () => {
    const mock = installMock({ initial: "locked" });
    const vault = mock.server.dir.current;
    vault.recoverStart(vault.currentRecoveryCode()!); // another tab, then this one was reloaded
    const user = userEvent.setup();
    renderApp();
    await screen.findByText(/The recovery was interrupted before it was finished/);
    await user.click(screen.getByRole("button", { name: "Start again" }));
    await screen.findByLabelText("Recovery code");
    expect(vault.state).toBe("LOCKED");
  });

  it("is not offered for a read-only vault", async () => {
    installMock({ initial: "locked", readOnly: "BACKUP_COPY" });
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    expect(screen.queryByRole("button", { name: "Forgot your master passphrase?" })).toBeNull();
  });
});

describe("recovery code: the Security dialog", () => {
  it("shows that a code exists, never the code, and replaces it after a re-entry", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    const old = mock.server.dir.current.currentRecoveryCode()!;
    await user.click(screen.getByRole("button", { name: /Security/ }));
    const dialog = await screen.findByRole("dialog", { name: "Security" });
    expect(dialog.textContent).toMatch(/This vault has recovery code 1, created .+\. It is the way back/);
    expect(dialog.textContent).not.toContain(old.slice(6, 11));

    await user.click(within(dialog).getByRole("button", { name: "Create a new recovery code" }));
    const recovery = await screen.findByRole("dialog", { name: "New recovery code" });
    await user.type(within(recovery).getByLabelText("Current master passphrase"), "not the master passphrase");
    await user.click(within(recovery).getByRole("button", { name: "Show the new code" }));
    await waitFor(() => expect(formError()).toBe("The master passphrase is wrong."));
    await user.type(within(recovery).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.click(within(recovery).getByRole("button", { name: "Show the new code" }));
    const reEntry = parseSecretFrame(mock.callsTo("POST", "/api/slots/recovery/new").at(-1)!.body, 3).map(text);
    expect(reEntry).toEqual(["\u0001", "", SAMPLE_MASTER]);
    expect(mock.server.dir.current.currentRecoveryCode()).toBe(old); // not until confirmed
    const next = await confirmRecoveryCode(user);
    await waitFor(() => expect(toasts()).toContain("Recovery code 2 saved. Your previous recovery code no longer opens this vault."));
    expect(mock.server.dir.current.currentRecoveryCode()).toBe(next);
  });

  it("disables a new code on a read-only vault", async () => {
    installMock({ readOnly: "NOT_WRITABLE" });
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /Security/ }));
    const dialog = await screen.findByRole("dialog", { name: "Security" });
    expect((within(dialog).getByRole("button", { name: "Create a new recovery code" }) as HTMLButtonElement).disabled).toBe(true);
  });
});
