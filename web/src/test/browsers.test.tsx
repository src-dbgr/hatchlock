// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { parseSecretFrame } from "../lib/secretFrame";
import { installMock, renderApp, SAMPLE_MASTER, text, toasts, waitForVault } from "./harness";

beforeEach(() => {
  vi.spyOn(document, "hasFocus").mockReturnValue(true); // the tab has the focus, as when the user looks at it
});

afterEach(() => {
  vi.restoreAllMocks();
});

const stateCalls = (mock: ReturnType<typeof installMock>) => mock.callsTo("GET", "/api/state").length;

describe("browser requests at the top of the vault", () => {
  it("shows a pending pairing with its code for all vaults, learns of it when the tab gets the focus, and cancels it", async () => {
    const user = userEvent.setup();
    const mock = installMock();
    renderApp();
    await waitForVault();
    expect(screen.queryByRole("region", { name: "A browser asks to connect" })).toBeNull();

    mock.server.bridge.begin("Chrome", "Work profile");
    fireEvent.focus(window);
    const region = await screen.findByRole("region", { name: "A browser asks to connect" });
    expect(region.textContent).toContain("for all vaults on this computer");
    expect(region.textContent).toContain("chromium:abcdefghijklmnopabcdefghijklmnop");
    expect(region.textContent).toContain("Work profile");
    const code = within(region).getByLabelText("Code 4 8 2 9 1 3");
    expect(code.textContent).toBe("482 913");

    await user.click(within(region).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("region", { name: "A browser asks to connect" })).toBeNull());
    expect(mock.callsTo("POST", "/api/browsers/pairing/cancel")).toHaveLength(1);
  });

  it("asks for the state every two seconds while a pairing is pending", async () => {
    const mock = installMock();
    mock.server.bridge.begin();
    renderApp();
    await waitForVault();
    await screen.findByRole("region", { name: "A browser asks to connect" });
    const before = stateCalls(mock);
    await waitFor(() => expect(stateCalls(mock)).toBeGreaterThan(before), { timeout: 3500 });
  });

  it("says when the vault has no browser access", async () => {
    const mock = installMock();
    mock.server.dir.current.browserAccess = false;
    mock.server.bridge.begin();
    renderApp();
    const region = await screen.findByRole("region", { name: "A browser asks to connect" });
    expect(region.textContent).toContain("“No browser access” turned on");
  });

  it("enables Allow once only after a second with the tab focused, then allows the request", async () => {
    const user = userEvent.setup();
    const mock = installMock({ bridge: "demo" });
    renderApp();
    await waitForVault();
    const request = await screen.findByRole("region", { name: "Browser request" });
    expect(request.textContent).toContain("asks for the password of “Bank” on bank.example");
    expect(request.textContent).toContain("20 passwords and codes since the unlock");
    const allow = within(request).getByRole("button", { name: "Allow once" });
    expect((allow as HTMLButtonElement).disabled).toBe(true);
    await waitFor(() => expect((allow as HTMLButtonElement).disabled).toBe(false), { timeout: 2500 });
    await user.click(allow);
    await waitFor(() => expect(screen.queryByRole("region", { name: "Browser request" })).toBeNull());
    expect(mock.calls.filter((c) => c.method === "POST" && /\/confirmations\/[0-9a-f]+\/allow$/.test(c.url))).toHaveLength(1);
  });

  it("keeps Allow once disabled while the tab does not have the focus", async () => {
    vi.spyOn(document, "hasFocus").mockReturnValue(false);
    installMock({ bridge: "demo" });
    renderApp();
    const request = await screen.findByRole("region", { name: "Browser request" });
    await new Promise((r) => setTimeout(r, 1200));
    expect((within(request).getByRole("button", { name: "Allow once" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("refuses a request, or removes the pairing that made it", async () => {
    const user = userEvent.setup();
    const mock = installMock({ bridge: "demo" });
    renderApp();
    const request = await screen.findByRole("region", { name: "Browser request" });
    await user.click(within(request).getByRole("button", { name: "Refuse" }));
    await waitFor(() => expect(screen.queryByRole("region", { name: "Browser request" })).toBeNull());
    expect(mock.calls.filter((c) => /\/confirmations\/[0-9a-f]+\/refuse$/.test(c.url))).toHaveLength(1);

    const pairing = mock.server.bridge.pairings[0]!;
    mock.server.bridge.confirm("lookups", pairing, null, null, null, false);
    fireEvent.focus(window);
    const lookups = await screen.findByRole("region", { name: "Browser request" });
    expect(lookups.textContent).toContain("has looked up 200 websites");
    expect(within(lookups).getByRole("button", { name: "Allow 200 more lookups" })).toBeTruthy();
    await user.click(within(lookups).getByRole("button", { name: "Remove the pairing" }));
    await waitFor(() => expect(toasts()).toContain("The pairing was removed."));
    expect(mock.server.bridge.pairings.map((p) => p.label)).toEqual(["Firefox at home"]);
  });

  it("grants a re-prompt entry for one fill after the master passphrase", async () => {
    const user = userEvent.setup();
    const mock = installMock();
    mock.server.bridge.demo();
    mock.server.bridge.confirmations = [];
    const pairing = mock.server.bridge.pairings[0]!;
    mock.server.bridge.confirm("reprompt", pairing, "Bank", "bank.example", "password", false);
    renderApp();
    const request = await screen.findByRole("region", { name: "Browser request" });
    expect(request.textContent).toContain("asks for “Bank” on bank.example");
    expect(within(request).queryByRole("button", { name: "Allow once" })).toBeNull();
    await user.click(within(request).getByRole("button", { name: "Enter master passphrase…" }));
    const dialog = await screen.findByRole("dialog", { name: "Allow this login in the browser?" });
    expect(dialog.textContent).toContain("one fill, within two minutes");
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Allow once" }));
    await waitFor(() => expect(toasts()).toContain("Allowed once. Fill the login in the browser again within two minutes."));
    const grants = mock.calls.filter((c) => /\/confirmations\/[0-9a-f]+\/reprompt$/.test(c.url));
    expect(grants).toHaveLength(1);
    expect(parseSecretFrame(grants[0]!.body, 3).map(text)).toEqual(["\u0001", "", SAMPLE_MASTER]);
    await waitFor(() => expect(screen.queryByRole("region", { name: "Browser request" })).toBeNull());
  });

  it("shows released secrets until they are marked as seen", async () => {
    const user = userEvent.setup();
    const mock = installMock({ bridge: "demo" });
    mock.server.bridge.release(mock.server.bridge.pairings[1]!, "Mail", "mail.example", "copiedCode");
    renderApp();
    const notices = await screen.findByRole("region", { name: "Sent to browsers" });
    expect(notices.textContent).toContain("Chrome (“Work profile”) got the password of “GitHub” on github.com");
    expect(notices.textContent).toContain("Firefox (“Firefox at home”) got the one-time code (copied) of “Mail” on mail.example");
    await user.click(within(notices).getByRole("button", { name: "Seen: GitHub on github.com" }));
    await waitFor(() => expect(notices.textContent).not.toContain("GitHub"));
    const seen = mock.callsTo("POST", "/api/browsers/notices/seen");
    expect(JSON.parse(text(seen[0]!.body))).toEqual({ ids: [expect.any(String)] });
    expect(within(notices).queryByRole("button", { name: "All seen" })).toBeNull();
    await user.click(within(notices).getByRole("button", { name: "Seen: Mail on mail.example" }));
    await waitFor(() => expect(screen.queryByRole("region", { name: "Sent to browsers" })).toBeNull());
  });

  it("asks once whether a browser may save logins, and Allow turns it on for that pairing", async () => {
    const user = userEvent.setup();
    const mock = installMock();
    mock.server.bridge.demo();
    mock.server.bridge.confirmations = [];
    const firefox = mock.server.bridge.pairings[1]!;
    expect(firefox.write).toBe(false);
    mock.server.bridge.confirm("writeScope", firefox, null, null, null, false);
    renderApp();
    const request = await screen.findByRole("region", { name: "Browser request" });
    expect(request.textContent).toContain("Firefox (“Firefox at home”) asks to save logins in your vault");
    expect(request.textContent).toContain("can create logins and replace the saved passwords of the websites it names");
    const allow = within(request).getByRole("button", { name: "Allow saving logins" });
    await waitFor(() => expect((allow as HTMLButtonElement).disabled).toBe(false), { timeout: 2500 });
    await user.click(allow);
    await waitFor(() => expect(screen.queryByRole("region", { name: "Browser request" })).toBeNull());
    expect(firefox.write).toBe(true);
  });

  it("asks once whether a browser may fill identities, and Allow turns it on for that pairing", async () => {
    const user = userEvent.setup();
    const mock = installMock();
    mock.server.bridge.demo();
    mock.server.bridge.confirmations = [];
    const firefox = mock.server.bridge.pairings[1]!;
    expect(firefox.identities).toBe(false);
    mock.server.bridge.confirm("identityScope", firefox, null, null, null, false);
    renderApp();
    const request = await screen.findByRole("region", { name: "Browser request" });
    expect(request.textContent).toContain("asks to fill names, addresses and other details of your identities");
    const allow = within(request).getByRole("button", { name: "Allow filling identities" });
    await waitFor(() => expect((allow as HTMLButtonElement).disabled).toBe(false), { timeout: 2500 });
    await user.click(allow);
    await waitFor(() => expect(screen.queryByRole("region", { name: "Browser request" })).toBeNull());
    expect(firefox.identities).toBe(true);
  });

  it("asks for a click on every card a browser fills, naming the card and the page", async () => {
    const mock = installMock();
    mock.server.bridge.demo();
    mock.server.bridge.confirmations = [];
    const c = mock.server.bridge.confirm("secret", mock.server.bridge.pairings[0]!, "Visa private", "shop.example", "card", false);
    c.reason = "card";
    renderApp();
    const request = await screen.findByRole("region", { name: "Browser request" });
    expect(request.textContent).toContain("asks for the card details of “Visa private” on shop.example.");
    expect(request.textContent).toContain("Every card the browser fills needs your click here");
    expect(within(request).getByRole("button", { name: "Allow once" })).toBeTruthy();
  });

  it("asks to allow one more save beyond the write budget", async () => {
    const mock = installMock();
    mock.server.bridge.demo();
    mock.server.bridge.confirmations = [];
    const c = mock.server.bridge.confirm("write", mock.server.bridge.pairings[0]!, "new.example", "new.example", "save", false);
    c.action = "create";
    c.reason = "unlock";
    renderApp();
    const request = await screen.findByRole("region", { name: "Browser request" });
    expect(request.textContent).toContain("asks to save a new login for new.example.");
    expect(request.textContent).toContain("saved 10 logins since the unlock");
    expect(within(request).getByRole("button", { name: "Allow once" })).toBeTruthy();
  });

  it("names the login whose password a browser asks to replace, and why it needs a click", async () => {
    const mock = installMock();
    mock.server.bridge.demo();
    mock.server.bridge.confirmations = [];
    const update = mock.server.bridge.confirm("write", mock.server.bridge.pairings[0]!, "GitHub", "github.com", "save", false);
    update.action = "update";
    update.reason = "entryDaily";
    const generate = mock.server.bridge.confirm("write", mock.server.bridge.pairings[0]!, "Mail", "mail.example", "generate", false);
    generate.action = "update";
    generate.reason = "historyFull";
    renderApp();
    await waitFor(() => expect(screen.getAllByRole("region", { name: "Browser request" })).toHaveLength(2));
    const [first, second] = screen.getAllByRole("region", { name: "Browser request" });
    expect(first!.textContent).toContain("asks to replace the password of “GitHub” on github.com.");
    expect(first!.textContent).toContain("already replaced this login’s password today");
    expect(second!.textContent).toContain("asks to replace the password of “Mail” on mail.example with a generated one.");
    expect(second!.textContent).toContain("“Mail” already keeps 5 previous passwords; replacing its password drops the oldest one.");
  });

  it("names what the app copied for a browser", async () => {
    const mock = installMock({ bridge: "demo" });
    mock.server.bridge.release(mock.server.bridge.pairings[1]!, "Mail", "mail.example", "copiedPassword");
    mock.server.bridge.release(mock.server.bridge.pairings[1]!, "Mail", "mail.example", "copiedUsername");
    renderApp();
    const notices = await screen.findByRole("region", { name: "Sent to browsers" });
    expect(notices.textContent).toContain("Firefox (“Firefox at home”) got the password (copied) of “Mail” on mail.example");
    expect(notices.textContent).toContain("Firefox (“Firefox at home”) got the username (copied) of “Mail” on mail.example");
  });

  it("shows saved and generated logins as notices of their own", async () => {
    const mock = installMock({ bridge: "demo" });
    mock.server.bridge.release(mock.server.bridge.pairings[0]!, "new.example", "new.example", "saved");
    mock.server.bridge.release(mock.server.bridge.pairings[0]!, "GitHub", "github.com", "regenerated");
    renderApp();
    const notices = await screen.findByRole("region", { name: "Sent to browsers" });
    expect(notices.textContent).toContain("Chrome (“Work profile”): new login saved, “new.example” on new.example");
    expect(notices.textContent).toContain("Chrome (“Work profile”): new password generated, “GitHub” on github.com");
  });

  it("shows nothing of the bridge on the lock screen", async () => {
    installMock({ bridge: "demo", initial: "locked" });
    renderApp();
    await screen.findByLabelText("Master passphrase");
    expect(screen.queryByRole("region", { name: "Sent to browsers" })).toBeNull();
    expect(screen.queryByRole("region", { name: "Browser request" })).toBeNull();
  });
});

describe("Search in Hatchlock: choosing a login for a browser's page", () => {
  it("shows the page's origin, searches the vault's logins here, and sends only the one chosen, with its website", async () => {
    const user = userEvent.setup();
    const mock = installMock({ bridge: "demo" });
    mock.server.bridge.askPick("https://new.example:8443");
    renderApp();
    await waitForVault();
    const dialog = await screen.findByRole("dialog", { name: "Choose a login for the browser" });
    expect(dialog.textContent).toContain("Chrome (“Work profile”) has no login for this page");
    expect(dialog.querySelector(".pick-origin")?.textContent).toBe("https://new.example:8443");
    const before = mock.calls.length;
    await user.type(within(dialog).getByLabelText("Search logins"), "bank");
    expect(mock.calls.slice(before).filter((c) => c.url.includes("/api/browsers"))).toEqual([]); // no query leaves the tab
    const options = await within(dialog).findAllByRole("radio");
    expect(options).toHaveLength(1);
    await user.click(options[0]!);
    await within(dialog).findByText("Saved websites of “Bank”: bank.example");
    const website = within(dialog).getByRole("checkbox", { name: "Add this website to the entry" }) as HTMLInputElement;
    expect(website.checked).toBe(false); // off for every page
    await user.click(website);
    // the page is none of the login's sites: a warning and a second, explicit yes
    expect(within(dialog).getByRole("alert").textContent).toContain("Only add it if you are sure this site belongs to “Bank”.");
    const use = within(dialog).getByRole("button", { name: "Use this login" });
    await new Promise((r) => setTimeout(r, 1200));
    expect(use.getAttribute("aria-disabled")).toBe("true");
    await user.click(within(dialog).getByRole("checkbox", { name: "Yes, new.example belongs to “Bank”" }));
    await waitFor(() => expect(use.getAttribute("aria-disabled")).toBe("false"), { timeout: 2500 });
    await user.click(use);
    await waitFor(() => expect(toasts()).toContain("“Bank” can be filled on new.example now: open Hatchlock in the browser on that page again."));
    const chosen = mock.calls.filter((c) => /\/api\/browsers\/picks\/[0-9a-f]{16}\/choose$/.test(c.url));
    expect(chosen).toHaveLength(1);
    expect(JSON.parse(text(chosen[0]!.body))).toEqual({ entry: mock.server.dir.current.idOf("Bank"), addWebsite: true, otherSite: true });
    expect(mock.server.dir.current.getDetails(mock.server.dir.current.idOf("Bank")).urls).toContain("https://new.example:8443");
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Choose a login for the browser" })).toBeNull());
  });

  it("leaves the website off for an http page and sends nothing when cancelled", async () => {
    const user = userEvent.setup();
    const mock = installMock({ bridge: "demo" });
    mock.server.bridge.askPick("http://intranet.example");
    renderApp();
    const dialog = await screen.findByRole("dialog", { name: "Choose a login for the browser" });
    expect(dialog.textContent).toContain("This page is not encrypted (http).");
    expect((within(dialog).getByRole("checkbox", { name: "Add this website to the entry" }) as HTMLInputElement).checked).toBe(false);
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Choose a login for the browser" })).toBeNull());
    expect(mock.calls.filter((c) => /\/picks\/[0-9a-f]{16}\/cancel$/.test(c.url))).toHaveLength(1);
    expect(mock.calls.filter((c) => /\/picks\/[0-9a-f]{16}\/choose$/.test(c.url))).toHaveLength(0);
    expect(mock.server.bridge.chosen).toBeNull();
  });

  it("warns on a page that resembles a saved site and leaves the website off", async () => {
    const mock = installMock({ bridge: "demo" });
    mock.server.bridge.askPick("https://github-login.example", null, "github.com");
    renderApp();
    const dialog = await screen.findByRole("dialog", { name: "Choose a login for the browser" });
    expect(dialog.textContent).toContain("This page resembles github.com");
    expect((within(dialog).getByRole("checkbox", { name: "Add this website to the entry" }) as HTMLInputElement).checked).toBe(false);
  });

  it("adds a website of the login's own site without a second yes, and sends only the login otherwise", async () => {
    const user = userEvent.setup();
    const mock = installMock({ bridge: "demo" });
    mock.server.bridge.askPick("https://login.bank.example");
    renderApp();
    const dialog = await screen.findByRole("dialog", { name: "Choose a login for the browser" });
    await user.type(within(dialog).getByLabelText("Search logins"), "bank");
    await user.click((await within(dialog).findAllByRole("radio"))[0]!);
    await within(dialog).findByText("Saved websites of “Bank”: bank.example");
    await user.click(within(dialog).getByRole("checkbox", { name: "Add this website to the entry" }));
    expect(within(dialog).queryByRole("alert")).toBeNull();
    const use = within(dialog).getByRole("button", { name: "Use this login" });
    await waitFor(() => expect(use.getAttribute("aria-disabled")).toBe("false"), { timeout: 2500 });
    await user.click(use);
    await waitFor(() => expect(mock.server.bridge.chosen).toEqual({ origin: "https://login.bank.example", entry: mock.server.dir.current.idOf("Bank"), addWebsite: true }));
  });

  it("does not take the choice before the dialog was shown with the focus for a second", async () => {
    vi.spyOn(document, "hasFocus").mockReturnValue(false);
    const user = userEvent.setup();
    const mock = installMock({ bridge: "demo" });
    mock.server.bridge.askPick("https://new.example");
    renderApp();
    const dialog = await screen.findByRole("dialog", { name: "Choose a login for the browser" });
    await user.click((await within(dialog).findAllByRole("radio"))[0]!);
    const use = within(dialog).getByRole("button", { name: "Use this login" });
    await new Promise((r) => setTimeout(r, 1200));
    expect(use.getAttribute("aria-disabled")).toBe("true");
    await user.click(use);
    expect(mock.calls.filter((c) => /\/picks\/[0-9a-f]{16}\/choose$/.test(c.url))).toHaveLength(0);
  });

  it("lists a choice and an added website in Browser activity", async () => {
    const user = userEvent.setup();
    const mock = installMock({ bridge: "demo" });
    const pairing = mock.server.bridge.pairings[0]!;
    const line = (what: string) => ({ id: what, time: new Date().toISOString(), browser: pairing.browser, label: pairing.label, entry: "Bank", host: "new.example", what });
    mock.server.bridge.activity.unshift(line("picked"), line("websiteAdded"), line("pickCancelled"));
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Browsers" }));
    const dialog = await screen.findByRole("dialog", { name: "Browsers" });
    await within(dialog).findByText(/login chosen in Hatchlock for the page: “Bank” on new.example/);
    expect(dialog.textContent).toContain("website added to the login: “Bank” on new.example");
    expect(dialog.textContent).toContain("picker cancelled in the app on new.example");
  });
});

describe("the Browsers dialog", () => {
  it("lists the paired browsers with their last use and removes one", async () => {
    const user = userEvent.setup();
    const mock = installMock({ bridge: "demo" });
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Browsers" }));
    const dialog = await screen.findByRole("dialog", { name: "Browsers" });
    await within(dialog).findByText("Work profile");
    expect(dialog.textContent).toContain("Firefox at home");
    expect(dialog.textContent).toContain("gecko:hatchlock@example.org");
    expect(dialog.textContent).toMatch(/last used/);
    expect(dialog.textContent).toContain("“GitHub” on github.com");

    await user.click(within(dialog).getByRole("button", { name: "Remove Firefox at home (Firefox)" }));
    await waitFor(() => expect(within(dialog).queryByText("Firefox at home")).toBeNull());
    expect(mock.calls.filter((c) => c.method === "DELETE" && /\/api\/browsers\/pairings\/[0-9a-f]{32}$/.test(c.url))).toHaveLength(1);
    expect(toasts().some((t) => t.includes("“Firefox at home” is no longer connected"))).toBe(true);
  });

  it("lets a pairing save logins, off by default", async () => {
    const user = userEvent.setup();
    const mock = installMock({ bridge: "demo" });
    mock.server.bridge.release(mock.server.bridge.pairings[0]!, "Shop", "shop.example", "updated");
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Browsers" }));
    const dialog = await screen.findByRole("dialog", { name: "Browsers" });
    const firefox = await within(dialog).findByRole("checkbox", { name: "Firefox at home (Firefox) may save logins" });
    expect((firefox as HTMLInputElement).checked).toBe(false);
    expect((within(dialog).getByRole("checkbox", { name: "Work profile (Chrome) may save logins" }) as HTMLInputElement).checked).toBe(true);
    expect(dialog.textContent).toContain("password updated: “Shop” on shop.example");
    await user.click(firefox);
    await waitFor(() => expect(mock.server.bridge.pairings[1]!.write).toBe(true));
    const put = mock.calls.filter((c) => c.method === "PUT" && /\/api\/browsers\/pairings\/[0-9a-f]{32}\/write$/.test(c.url));
    expect(JSON.parse(text(put[0]!.body))).toEqual({ enabled: true });
  });

  it("lets a pairing fill identities, off by default", async () => {
    const user = userEvent.setup();
    const mock = installMock({ bridge: "demo" });
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Browsers" }));
    const dialog = await screen.findByRole("dialog", { name: "Browsers" });
    const firefox = await within(dialog).findByRole("checkbox", { name: "Firefox at home (Firefox) may fill identities" });
    expect((firefox as HTMLInputElement).checked).toBe(false);
    await user.click(firefox);
    await waitFor(() => expect(mock.server.bridge.pairings[1]!.identities).toBe(true));
    const put = mock.calls.filter((c) => c.method === "PUT" && /\/api\/browsers\/pairings\/[0-9a-f]{32}\/identities$/.test(c.url));
    expect(JSON.parse(text(put[0]!.body))).toEqual({ enabled: true });
  });

  it("removes every pairing at once", async () => {
    const user = userEvent.setup();
    const mock = installMock({ bridge: "demo" });
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Browsers" }));
    const dialog = await screen.findByRole("dialog", { name: "Browsers" });
    await user.click(await within(dialog).findByRole("button", { name: "Remove all browser pairings" }));
    await waitFor(() => expect(within(dialog).getByText(/No browser is paired/)).toBeTruthy());
    expect(mock.server.bridge.pairings).toHaveLength(0);
  });

  it("turns on No browser access for this vault", async () => {
    const user = userEvent.setup();
    const mock = installMock();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Browsers" }));
    const dialog = await screen.findByRole("dialog", { name: "Browsers" });
    const box = await within(dialog).findByRole("checkbox", { name: "No browser access" });
    expect((box as HTMLInputElement).checked).toBe(false);
    await user.click(box);
    await waitFor(() => expect((within(dialog).getByRole("checkbox", { name: "No browser access" }) as HTMLInputElement).checked).toBe(true));
    expect(JSON.parse(text(mock.callsTo("PUT", "/api/settings/browser-access")[0]!.body))).toEqual({ enabled: false });
    expect(mock.server.dir.current.browserAccess).toBe(false);
  });

  it("says why the browser connection does not run", async () => {
    const user = userEvent.setup();
    installMock({ bridge: "off" });
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Browsers" }));
    const dialog = await screen.findByRole("dialog", { name: "Browsers" });
    expect(await within(dialog).findByText(/is not private/)).toBeTruthy();
    expect(within(dialog).getByText(/Nothing yet/)).toBeTruthy();
  });

  it("sets up the browser connection for the browsers found and removes it again", async () => {
    const user = userEvent.setup();
    const mock = installMock();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Browsers" }));
    const dialog = await screen.findByRole("dialog", { name: "Browsers" });
    const section = await within(dialog).findByRole("region", { name: "Browser connection" });
    expect(section.textContent).toContain("Chrome · not set up");
    expect(section.textContent).toContain("Firefox · not set up");
    expect(section.textContent).not.toContain("Edge");

    await user.click(within(section).getByRole("button", { name: "Set up browsers" }));
    await waitFor(() => expect(section.textContent).toContain("Chrome · set up"));
    expect(mock.callsTo("POST", "/api/browsers/hosts/setup")).toHaveLength(1);
    expect(toasts().some((t) => t.includes("Chrome: set up"))).toBe(true);

    await user.click(within(section).getByRole("button", { name: "Remove from browsers" }));
    await waitFor(() => expect(section.textContent).toContain("Chrome · not set up"));
    expect(mock.callsTo("POST", "/api/browsers/hosts/remove")).toHaveLength(1);
  });

  it("refuses to set up browsers when the installation is not private", async () => {
    const user = userEvent.setup();
    const mock = installMock();
    mock.server.bridge.hostRefusal = {
      reason: "HOSTS_INSTALLATION_REFUSED",
      data: { os: "mac", cause: { reason: "INSTALLATION_PATH", path: "/Users/me/Downloads/Hatchlock.app", problem: "notInApplications" } },
      message:
        "/Users/me/Downloads/Hatchlock.app is not in /Applications or ~/Applications. Move Hatchlock to Applications first, then set up again.",
    };
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: "Browsers" }));
    const dialog = await screen.findByRole("dialog", { name: "Browsers" });
    const section = await within(dialog).findByRole("region", { name: "Browser connection" });
    expect(section.textContent).toContain("Move Hatchlock to Applications first");
    expect((within(section).getByRole("button", { name: "Set up browsers" }) as HTMLButtonElement).disabled).toBe(true);
  });
});
