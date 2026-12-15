// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import { confirmRecoveryCode, createdMaster, formError, installMock, renderApp, SAMPLE_MASTER, toasts, waitForVault } from "./harness";

const FILE = "/data/HIBP downloads/pwnedpasswords.txt";
const LEAKED = "correct horse battery staple";

const json = (status: number, value: unknown) =>
  new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });

afterEach(() => localStorage.removeItem("hatchlock.breachFile"));

describe("leak check of a new passphrase against the remembered Pwned Passwords file", () => {
  it("says that nothing is checked without a file, and sends no file", async () => {
    const mock = installMock({ initial: "uninitialized" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Create vault/ });
    expect(
      screen.getByText("Not checked against leaked passwords: no Pwned Passwords file is set (see “Check passwords”)."),
    ).toBeTruthy();
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.type(screen.getByLabelText("Repeat master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Next: your recovery code" }));
    await confirmRecoveryCode(user);
    await waitForVault();
    expect(mock.callsTo("POST", "/api/vault")[0]!.headers.get("X-Breach-File")).toBeNull();
  });

  it("sends the remembered file along and shows the refusal of a leaked master at the passphrase", async () => {
    localStorage.setItem("hatchlock.breachFile", FILE);
    const mock = installMock({ initial: "uninitialized" });
    let refused = false;
    mock.overrides.push((method, url) => {
      if (method !== "POST" || url !== "/api/vault" || refused) return null;
      refused = true;
      return json(400, { error: "Too weak", reason: "PASSPHRASE_BREACHED", count: 3645804 });
    });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Create vault/ });
    expect(screen.getByText("Checked against your Pwned Passwords file pwnedpasswords.txt when you continue.")).toBeTruthy();
    await user.type(screen.getByLabelText("Master passphrase"), LEAKED);
    await user.type(screen.getByLabelText("Repeat master passphrase"), LEAKED);
    await user.click(screen.getByRole("button", { name: "Next: your recovery code" }));
    await confirmRecoveryCode(user);
    await waitFor(() =>
      expect(formError()?.trim()).toBe(
        "Too weak: this passphrase appears 3,645,804 times in your Pwned Passwords file of leaked passwords. Choose another one; “Suggest a passphrase” makes one.",
      ),
    );
    const sent = mock.callsTo("POST", "/api/vault")[0]!;
    expect(sent.headers.get("X-Breach-File")).toBe(encodeURIComponent(FILE));
    expect(createdMaster(sent.body)).toBe(LEAKED);
    expect(await screen.findByLabelText("Master passphrase")).toBeTruthy(); // back at the passphrase step
  });

  it("goes on when the file cannot be used, and says the check was skipped and why", async () => {
    localStorage.setItem("hatchlock.breachFile", FILE);
    const mock = installMock();
    mock.overrides.push((method, url) =>
      method === "PUT" && url === "/api/vault/master"
        ? new Response(null, { status: 204, headers: { "X-Breach-Check": "skipped", "X-Breach-Check-Problem": "notAFile" } })
        : null,
    );
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /Security/ }));
    const dialog = await screen.findByRole("dialog", { name: "Security" });
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.type(within(dialog).getByLabelText("New master passphrase"), "a much better passphrase");
    await user.type(within(dialog).getByLabelText("Repeat new master passphrase"), "a much better passphrase");
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await waitFor(() =>
      expect(toasts()).toContain(
        `The leak check was skipped: ${FILE} is not a file. Choose the file again in “Check passwords”.`,
      ),
    );
    expect(mock.callsTo("PUT", "/api/vault/master")[0]!.headers.get("X-Breach-File")).toBe(encodeURIComponent(FILE));
  });
});
