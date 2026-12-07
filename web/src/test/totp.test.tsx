// @vitest-environment jsdom
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { MockServer } from "../../mock/server.ts";
import { totpCode } from "../../mock/format7.ts";
import { parseSecretFrame } from "../lib/secretFrame";
import { installMock, renderApp, text, toasts, waitForVault } from "./harness";

const codeCalls = (mock: ReturnType<typeof installMock>) => mock.calls.filter((c) => c.method === "GET" && /\/fields\/[^/]+\/code$/.test(c.url));

function setVisibility(state: "visible" | "hidden") {
  Object.defineProperty(document, "visibilityState", { configurable: true, get: () => state });
  document.dispatchEvent(new Event("visibilitychange"));
}

async function openGithub(user = userEvent.setup()) {
  renderApp();
  await waitForVault();
  await user.click(await screen.findByRole("button", { name: "Show details for github.com" }));
  const card = document.getElementById(screen.getByRole("button", { name: "Hide details for github.com" }).getAttribute("aria-controls")!)!;
  return { user, card };
}

describe("one-time codes", () => {
  it("shows the code with the seconds left, asks once per period and only while visible", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true, now: new Date("2026-12-07T10:00:05Z") });
    try {
      const mock = installMock();
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      expect(codeCalls(mock)).toHaveLength(0); // not before the entry is opened
      const { card } = await openGithub(user);
      const expected = totpCode(`otpauth://totp/?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30`, Date.now()).code;
      const code = await within(card).findByText(`${expected.slice(0, 3)} ${expected.slice(3)}`);
      expect(code.getAttribute("aria-live")).toBe("polite");
      expect(within(card).getByText(/^\d+ s$/)).toBeTruthy();
      expect(codeCalls(mock)).toHaveLength(1);

      // the next request when the period ends, not before
      await act(async () => vi.advanceTimersByTime(20_000));
      expect(codeCalls(mock)).toHaveLength(1);
      await act(async () => vi.advanceTimersByTime(6_000));
      await waitFor(() => expect(codeCalls(mock)).toHaveLength(2));

      // hidden tab: the code is dropped and nothing is asked
      act(() => setVisibility("hidden"));
      expect(within(card).queryByText(/^\d{3} \d{3}$/)).toBeNull();
      await act(async () => vi.advanceTimersByTime(90_000));
      expect(codeCalls(mock)).toHaveLength(2);
      act(() => setVisibility("visible"));
      await waitFor(() => expect(codeCalls(mock)).toHaveLength(3));

      // a closed entry asks nothing
      await user.click(screen.getByRole("button", { name: "Hide details for github.com" }));
      await act(async () => vi.advanceTimersByTime(120_000));
      expect(codeCalls(mock)).toHaveLength(3);
    } finally {
      setVisibility("visible");
      vi.useRealTimers();
    }
  });

  it("copies the code like a password", async () => {
    installMock();
    const { user, card } = await openGithub();
    await within(card).findByText(/^\d{3} \d{3}$/);
    await user.click(within(card).getByRole("button", { name: "Copy One-time code of github.com" }));
    await waitFor(() => expect(toasts()).toContain("One-time code copied. The clipboard clears in 20 s."));
    expect(await navigator.clipboard.readText()).toMatch(/^\d{6}$/);
  });

  it("asking for a code does not count as activity on the server", async () => {
    let now = 0;
    const server = new MockServer({ token: "t", delay: async () => undefined, idleLockSeconds: 60, now: () => now });
    const vault = server.dir.current;
    const github = vault.idOf("github.com");
    const field = vault.getDetails(github).fields.find((f) => f.kind === "totp")!.id;
    const get = (url: string) => server.handle({ method: "GET", url, headers: { authorization: "Bearer t" }, body: Buffer.alloc(0) });
    expect((await get("/api/entries")).status).toBe(200);
    now = 50_000;
    expect((await get(`/api/entries/${github}/fields/${field}/code`)).status).toBe(200);
    now = 70_000;
    expect((await get("/api/entries")).status).toBe(423); // idle since 0
  });
});

describe("adding a one-time code", () => {
  it("tells the cost of the first code of a vault and sends the key in the frame", async () => {
    const mock = installMock();
    mock.server.dir.current.removeTotpFields();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(await screen.findByRole("button", { name: "Show details for Bank" }));
    await user.click(screen.getByRole("button", { name: /Fields/ }));
    const dialog = await screen.findByRole("dialog", { name: "Fields of Bank" });
    await user.click(within(dialog).getByRole("button", { name: "Add field" }));
    expect(within(dialog).queryByText(/turns two factors into one/)).toBeNull();
    await user.selectOptions(within(dialog).getByLabelText("Kind of field"), "totp");
    expect(within(dialog).getByText(/turns two factors into one/)).toBeTruthy();
    expect(within(dialog).getByText(/second vault with its own master passphrase/)).toBeTruthy();
    await user.type(within(dialog).getByLabelText(/^Label/), "2FA");
    await user.type(within(dialog).getByLabelText("Key or otpauth:// address"), "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP");
    await user.click(within(dialog).getByRole("button", { name: "Add field" }));
    expect(await within(dialog).findByText(/Counter-based codes \(HOTP\) are not supported/)).toBeTruthy();
    const input = within(dialog).getByLabelText("Key or otpauth:// address") as HTMLInputElement;
    await user.clear(input);
    await user.type(input, "jbsw y3dp ehpk 3pxp");
    await user.click(within(dialog).getByRole("button", { name: "Add field" }));
    await within(dialog).findByRole("button", { name: "Change 2FA" });
    const calls = mock.calls.filter((c) => c.method === "POST" && c.url.endsWith("/fields"));
    expect(text(parseSecretFrame(calls.at(-1)!.body, 2)[1]!)).toBe("jbsw y3dp ehpk 3pxp");

    // the vault has a code now: the next one says nothing
    await user.click(within(dialog).getByRole("button", { name: "Add field" }));
    await user.selectOptions(within(dialog).getByLabelText("Kind of field"), "totp");
    expect(within(dialog).queryByText(/turns two factors into one/)).toBeNull();
  });

  it("is quiet when the vault has a code already", async () => {
    installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(await screen.findByRole("button", { name: "Show details for Bank" }));
    await user.click(screen.getByRole("button", { name: /Fields/ }));
    const dialog = await screen.findByRole("dialog", { name: "Fields of Bank" });
    await user.click(within(dialog).getByRole("button", { name: "Add field" }));
    await user.selectOptions(within(dialog).getByLabelText("Kind of field"), "totp");
    expect(within(dialog).queryByText(/turns two factors into one/)).toBeNull();
    // without BarcodeDetector (jsdom, Firefox, Safari) there is no QR input
    expect(within(dialog).queryByLabelText(/QR code/)).toBeNull();
  });

  it("reads the key from a QR code image where the browser can (BarcodeDetector)", async () => {
    const uri = "otpauth://totp/Shop:jane?secret=JBSWY3DPEHPK3PXP&issuer=Shop";
    const detect = vi.fn(async () => [{ rawValue: uri }]);
    vi.stubGlobal(
      "BarcodeDetector",
      Object.assign(
        class {
          detect = detect;
        },
        { getSupportedFormats: async () => ["qr_code"] },
      ),
    );
    const close = vi.fn();
    vi.stubGlobal("createImageBitmap", vi.fn(async () => ({ close })));
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(await screen.findByRole("button", { name: "Show details for Bank" }));
    await user.click(screen.getByRole("button", { name: /Fields/ }));
    const dialog = await screen.findByRole("dialog", { name: "Fields of Bank" });
    await user.click(within(dialog).getByRole("button", { name: "Add field" }));
    await user.selectOptions(within(dialog).getByLabelText("Kind of field"), "totp");
    await user.upload(within(dialog).getByLabelText(/QR code from an image/), new File([new Uint8Array([137, 80, 78, 71])], "qr.png", { type: "image/png" }));
    await waitFor(() => expect((within(dialog).getByLabelText("Key or otpauth:// address") as HTMLInputElement).value).toBe(uri));
    expect(close).toHaveBeenCalled();
    await user.click(within(dialog).getByRole("button", { name: "Add field" }));
    await waitFor(() => expect(mock.calls.filter((c) => c.method === "POST" && c.url.endsWith("/fields"))).toHaveLength(1));
    const [, secret] = parseSecretFrame(mock.calls.filter((c) => c.method === "POST" && c.url.endsWith("/fields"))[0]!.body, 2).map(text);
    expect(secret).toBe(uri);
  });
});
