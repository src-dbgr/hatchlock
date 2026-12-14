// @vitest-environment jsdom
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import { setLanguage } from "../i18n";
import { parseSecretFrame } from "../lib/secretFrame";
import { mockDevice } from "../../mock/vault.ts";
import { axeViolations } from "./axe";
import { formError, installMock, renderApp, SAMPLE_MASTER, text, waitForVault } from "./harness";

const MAC = "01010101010101010101010101010101";
const PHONE = "02020202020202020202020202020202";
const ODD = "03030303030303030303030303030303";

/** The vault with three devices: a Mac guarded by its password, an iPhone, one with values this version does not know. */
function installDevices() {
  const mock = installMock();
  mock.server.dir.current.deviceSlots = [
    mockDevice(MAC, { label: "Work Mac", platform: "macOS", protection: "passcode", model: "Mac" }),
    mockDevice(PHONE, { label: "iPhone, 2 Dec 2026", model: "iPhone" }),
    mockDevice(ODD, { label: "", protection: null, protectionUnknown: true, model: null, modelUnknown: true, created: null }),
  ];
  return mock;
}

async function openSecurity() {
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await user.click(screen.getByRole("button", { name: /Security/ }));
  const dialog = await screen.findByRole("dialog", { name: "Security" });
  return { user, dialog };
}

afterEach(async () => {
  await act(() => setLanguage("en"));
});

describe("devices with Touch ID or Face ID", () => {
  it("lists the devices with what their app wrote, unknown values as unknown", async () => {
    installDevices();
    const { dialog } = await openSecurity();
    expect(within(dialog).getByRole("heading", { name: "Devices" })).toBeTruthy();
    await within(dialog).findByText("Work Mac");
    expect(within(dialog).getByText(/macOS · Mac · device password · added .* · ID 01010101/)).toBeTruthy();
    expect(within(dialog).getByText(/Anyone who knows the login password of Work Mac and has that Mac/)).toBeTruthy();
    expect(within(dialog).getByText("iOS without a name")).toBeTruthy();
    expect(within(dialog).getByText("iOS · model unknown · protection unknown · ID 03030303")).toBeTruthy();
    expect(within(dialog).getByRole("button", { name: "Remove iPhone, 2 Dec 2026" })).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
  });

  it("shows a label or model another app wrote without control or formatting characters, and cuts long ones", async () => {
    const mock = installMock();
    mock.server.dir.current.deviceSlots = [
      mockDevice(MAC, { label: "Anna\u202Eslihc\u200B\u0007", model: "M".repeat(200), platform: "macOS" }),
      mockDevice(PHONE, { label: "unknown", model: "unknown" }),
    ];
    const { user, dialog } = await openSecurity();
    await within(dialog).findByText("Anna?slihc??");
    expect(within(dialog).getByText(new RegExp(`macOS · ${"M".repeat(64)}… · Touch ID or Face ID`))).toBeTruthy();
    expect(dialog.textContent).not.toMatch(/[\u202E\u200B\u0007]/);
    expect(within(dialog).getByText(/^iOS · unknown · Touch ID or Face ID/), "a model called unknown is shown as it is").toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Remove Anna?slihc??" }));
    const remove = await screen.findByRole("dialog", { name: "Remove device?" });
    expect(remove.textContent).not.toMatch(/[\u202E\u200B\u0007]/);
  });

  it("has no Devices section without devices", async () => {
    const mock = installMock();
    const { dialog } = await openSecurity();
    expect(within(dialog).queryByRole("heading", { name: "Devices" })).toBeNull();
    expect(mock.callsTo("GET", "/api/slots")).toHaveLength(0);
  });

  it("removes a device with the master passphrase, says what copies still do, and offers the re-key", async () => {
    const mock = installDevices();
    const { user, dialog } = await openSecurity();
    await user.click(await within(dialog).findByRole("button", { name: "Remove iPhone, 2 Dec 2026" }));
    const remove = await screen.findByRole("dialog", { name: "Remove device?" });
    expect(within(remove).getByText(/Copies of the vault made before now can still be opened with that device/)).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });

    // nothing is sent without the master; a wrong one is reported at the field
    await user.click(within(remove).getByRole("button", { name: "Remove device" }));
    expect(formError()).toMatch(/Enter your current master passphrase/);
    await user.type(within(remove).getByLabelText("Current master passphrase"), "not the master passphrase");
    await user.click(within(remove).getByRole("button", { name: "Remove device" }));
    await waitFor(() => expect(formError()).toMatch(/master passphrase is wrong/));
    expect(mock.server.dir.current.deviceSlots).toHaveLength(3);

    await user.type(within(remove).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.click(within(remove).getByRole("button", { name: "Remove device" }));
    const done = await screen.findByRole("dialog", { name: "Device removed" });
    expect(within(done).getByText(/iPhone, 2 Dec 2026 can no longer unlock this vault/)).toBeTruthy();
    expect(within(done).getByText(/a lost iPhone usually holds one/)).toBeTruthy();
    expect(within(done).getByRole("button", { name: "Re-key the vault…" })).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });

    const calls = mock.callsTo("POST", "/api/slots/remove");
    expect(calls).toHaveLength(2);
    expect(parseSecretFrame(calls[1]!.body, 4).map(text)).toEqual(["\u0001", "", SAMPLE_MASTER, PHONE]);
    expect(mock.server.dir.current.deviceSlots.map((d) => d.id)).toEqual([MAC, ODD]);

    await user.click(within(done).getByRole("button", { name: "Re-key the vault…" }));
    await screen.findByRole("dialog", { name: "Something leaked?" });
  });

  it("shows the server's reason when the device is gone meanwhile", async () => {
    const mock = installDevices();
    const { user, dialog } = await openSecurity();
    await user.click(await within(dialog).findByRole("button", { name: "Remove Work Mac" }));
    const remove = await screen.findByRole("dialog", { name: "Remove device?" });
    mock.server.dir.current.deviceSlots = [];
    await user.type(within(remove).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.click(within(remove).getByRole("button", { name: "Remove device" }));
    await waitFor(() => expect(formError()).toMatch(/no such device any more/));
  });

  it("speaks German", async () => {
    installDevices();
    await act(() => setLanguage("de"));
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Passwörter/ });
    await user.click(screen.getByRole("button", { name: /Sicherheit/ }));
    const dialog = await screen.findByRole("dialog", { name: "Sicherheit" });
    expect(within(dialog).getByRole("heading", { name: "Geräte" })).toBeTruthy();
    await within(dialog).findByText(/Gerätepasswort/);
    expect(within(dialog).getByText(/Wer das Anmeldepasswort von Work Mac kennt/)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Work Mac entfernen" }));
    const remove = await screen.findByRole("dialog", { name: "Gerät entfernen?" });
    expect(within(remove).getByText(/Kopien des Tresors, die vor jetzt entstanden sind/)).toBeTruthy();
    expect({ violations: await axeViolations() }).toEqual({ violations: [] });
  });
});
