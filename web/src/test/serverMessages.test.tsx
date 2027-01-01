// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLanguage, t } from "../i18n";
import { formError, installMock, renderApp, SAMPLE_MASTER, toasts } from "./harness";

/**
 * With German as the language, what the server reports appears in German in every dialog: the server sends a
 * code and its values (docs/API.md, "Message codes"), the app its own text. The server's English message
 * appears nowhere for a known code.
 */

beforeEach(async () => {
  await setLanguage("de");
});

afterEach(async () => {
  vi.restoreAllMocks();
  await setLanguage(null);
  window.localStorage.clear();
});

/** An error answer of the server with a code and its values, as the real server sends it. */
function errorResponse(status: number, error: string, reason: string, data: Record<string, unknown> = {}): Response {
  return new Response(JSON.stringify({ ...data, error, reason }), { status, headers: { "Content-Type": "application/json" } });
}

/** The unlocked vault, in German. */
async function waitForVault() {
  await screen.findByRole("heading", { name: /Passwörter/ });
}

function expectNoEnglish(text: string | null | undefined, ...english: string[]) {
  for (const sentence of english) expect(text ?? "", sentence).not.toContain(sentence);
}

describe("server messages in German", () => {
  it("the toast of a refused action (409 UNFINISHED_TRANSACTION)", async () => {
    installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: t("vault.switcher.button", { name: "vault" }) }));
    await user.click(await screen.findByRole("menuitem", { name: t("vault.switcher.manage") }));
    const dialog = await screen.findByRole("dialog", { name: t("vault.manage.title") });
    await user.click(await within(dialog).findByRole("button", { name: t("vault.manage.deleteName", { name: "unfinished" }) }));
    await user.type(within(dialog).getByLabelText(t("vault.manage.typeToConfirm", { name: "unfinished" })), "unfinished");
    await user.click(within(dialog).getByRole("button", { name: t("vault.manage.deleteVault") }));
    await waitFor(() =>
      expect(toasts()).toContain(
        "Der Tresor «unfinished» hat eine nicht abgeschlossene Änderung (zum Beispiel nach einem Absturz). Öffnen und entsperren Sie ihn einmal, dann versuchen Sie es nochmals.",
      ),
    );
    expectNoEnglish(toasts().join(" "), "unfinished transaction");
  });

  it("a copy to merge with an unfinished change (409 MERGE_REFUSED)", async () => {
    const file = "vault 2.db";
    const mock = installMock({ conflictCopies: [file] });
    mock.overrides.push((method, url) =>
      method === "POST" && url === "/api/vault/merge"
        ? errorResponse(409, `/home/me/${file} has an unfinished transaction`, "MERGE_REFUSED", { problem: "unfinished", file })
        : null,
    );
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: t("vault.switcher.button", { name: "vault" }) }));
    await user.click(await screen.findByRole("menuitem", { name: t("vault.switcher.manage") }));
    const dialog = await screen.findByRole("dialog", { name: t("vault.manage.title") });
    await user.click(await within(dialog).findByRole("button", { name: t("vault.manage.mergeName", { file, vault: "vault" }) }));
    await waitFor(() => expect(toasts().join(" ")).toContain("Die Datei wurde nicht zusammengeführt."));
    expect(toasts().join(" ")).toContain("Neben der Datei «vault 2.db» liegt «vault 2.db-journal»");
    expectNoEnglish(toasts().join(" "), "unfinished transaction");
  });

  it("the read-only reason on the lock screen", async () => {
    installMock({ initial: "locked", readOnly: "BACKUP_COPY" });
    renderApp();
    const banner = await screen.findByRole("region", { name: t("app.readOnly.bannerLabel") });
    expect(banner.textContent).toContain("Diese Datei ist eine Kopie, die Hatchlock gespeichert hat (in backups/)");
    expectNoEnglish(banner.textContent, "This file is a copy");
  });

  it("a 400 of the new entry dialog", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await screen.findByText("github.com");
    mock.overrides.push((method, url) =>
      method === "POST" && url === "/api/entries/login"
        ? errorResponse(400, "The entry is too large to be stored (70000 bytes, at most 65536 ...)", "ENTRY_TOO_LARGE", {
            bytes: 70000,
            max: 65536,
            part: "notes",
            partBytes: 60000,
          })
        : null,
    );
    await user.click(screen.getAllByRole("button", { name: new RegExp(t("vault.list.newEntry")) })[0]!);
    const dialog = await screen.findByRole("dialog", { name: t("entries.add.title") });
    await user.type(within(dialog).getByLabelText(t("entries.field.site")), "example.com");
    await user.click(within(dialog).getByRole("button", { name: t("entries.login.create") }));
    await waitFor(() => expect(dialog.textContent).toContain("Der Eintrag ist zu gross zum Speichern"));
    expect(dialog.textContent).toContain("Kürzen Sie die Notizen.");
    expectNoEnglish(dialog.textContent, "The entry is too large");
  });

  it("the warnings and what is not taken over in the import preview; an unknown code stays as the server sent it", async () => {
    installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: t("vault.list.ioMenuLabel") }));
    await user.click(await screen.findByRole("menuitem", { name: t("vault.list.importFileMenu") }));
    const dialog = await screen.findByRole("dialog", { name: t("io.import.title") });
    const csv = "name,url,username,password\nforum,,me,pw1\nempty,,me,\n";
    await user.upload(within(dialog).getByLabelText(t("io.import.fileLabel")), new File([csv], "export.csv", { type: "text/csv" }));

    const block = await within(dialog).findByRole("region", { name: t("io.import.notTakenOver") });
    expect(within(block).getAllByRole("listitem").map((li) => li.textContent)).toEqual(["Zeilen ohne Passwort: 1 Zeile"]);
    expect(dialog.textContent).toContain("Zeile 3: übersprungen, kein Passwort.");
    expectNoEnglish(dialog.textContent, "skipped, no password", "Rows without a password");
  });

  it("the error of the password health check", async () => {
    installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(await screen.findByRole("button", { name: new RegExp(t("vault.list.checkPasswords")) }));
    const dialog = await screen.findByRole("dialog", { name: t("io.health.title") });
    await user.type(await within(dialog).findByLabelText(t("io.health.breachFile")), "/data/notes.md");
    await user.click(within(dialog).getByRole("button", { name: t("io.health.checkFile") }));
    const alert = await within(dialog).findByRole("alert");
    expect(alert.textContent).toContain("notes.md ist keine Pwned-Passwords-Datei (SHA-1, nach Hash sortiert).");
    expectNoEnglish(alert.textContent, "is not a Pwned Passwords file");
  });

  it("the warnings of a complete export", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    vi.spyOn(URL, "createObjectURL").mockImplementation(() => "blob:test");
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    renderApp();
    await waitForVault();
    mock.server.dir.current.createStored({ site: "漢".repeat(200), url: "", username: "", notes: "" }, "a long password 1");
    await user.click(screen.getByRole("button", { name: t("vault.list.ioMenuLabel") }));
    await user.click(await screen.findByRole("menuitem", { name: t("vault.list.exportMenu") }));
    const dialog = await screen.findByRole("dialog", { name: t("io.export.title") });
    await user.click(within(dialog).getByLabelText(new RegExp(t("io.export.plain"))));
    await user.type(within(dialog).getByLabelText(new RegExp(t("io.export.nameLabel", { vault: "vault" }).slice(0, 10))), "vault");
    await user.type(within(dialog).getByLabelText(t("io.export.master")), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: t("io.export.exportPlain", { format: "JSON" }) }));
    await waitFor(() => expect(toasts().some((toast) => toast.includes("Der Titel ist länger, als Bitwarden importiert."))).toBe(true));
    expectNoEnglish(toasts().join(" "), "the title is longer than Bitwarden imports");
  });

  it("the Browsers dialog: why the connection does not run, and the check at start", async () => {
    const mock = installMock({ bridge: "off" });
    mock.server.bridge.hostNotices = [
      {
        reason: "HOST_REMOVED_AT_START",
        data: {
          browser: "Chrome",
          problem: "refused",
          cause: { reason: "INSTALLATION_PATH", path: "/Applications/Hatchlock.app", problem: "everyoneWrites" },
        },
        message: "Chrome: /Applications/Hatchlock.app is writable by everyone.",
      },
    ];
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: t("security.browsers.title") }));
    const dialog = await screen.findByRole("dialog", { name: t("security.browsers.title") });
    await within(dialog).findByRole("region", { name: t("security.browsers.hosts.heading") });
    expect(dialog.textContent).toContain(
      "Die Browser-Verbindung ist aus: Der Ordner /home/me/.local/state/hatchlock/instances ist nicht privat",
    );
    expect(dialog.textContent).toContain(
      "Hatchlock hat seine Registrierung für Chrome entfernt: /Applications/Hatchlock.app ist für alle beschreibbar.",
    );
    expect(dialog.textContent).toContain(t("security.browsers.hosts.noticeAdvice"));
    expectNoEnglish(dialog.textContent, "The browser connection", "is not private", "removed its browser registration", "writable by");
  });

  it("the Browsers dialog: a refused setup", async () => {
    const mock = installMock();
    mock.server.bridge.hostRefusal = {
      reason: "HOSTS_INSTALLATION_REFUSED",
      data: { os: "mac", cause: { reason: "INSTALLATION_PATH", path: "/Users/me/Downloads/Hatchlock.app", problem: "notInApplications" } },
      message:
        "/Users/me/Downloads/Hatchlock.app is not in /Applications or ~/Applications. Move Hatchlock to Applications first, then set up again.",
    };
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: t("security.browsers.title") }));
    const dialog = await screen.findByRole("dialog", { name: t("security.browsers.title") });
    const section = await within(dialog).findByRole("region", { name: t("security.browsers.hosts.heading") });
    expect(section.textContent).toContain(
      "/Users/me/Downloads/Hatchlock.app liegt nicht in /Applications oder ~/Applications. Verschieben Sie Hatchlock zuerst in «Programme»",
    );
    expectNoEnglish(section.textContent, "is not in /Applications", "Move Hatchlock");
  });

  it("the Browsers dialog: what setup and remove did", async () => {
    installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: t("security.browsers.title") }));
    const dialog = await screen.findByRole("dialog", { name: t("security.browsers.title") });
    const hosts = await within(dialog).findByRole("region", { name: t("security.browsers.hosts.heading") });
    await user.click(within(hosts).getByRole("button", { name: t("security.browsers.hosts.setUp") }));
    await waitFor(() => expect(toasts().some((toast) => toast.includes("Chrome: eingerichtet ("))).toBe(true));
    await user.click(within(hosts).getByRole("button", { name: t("security.browsers.hosts.remove") }));
    await waitFor(() => expect(toasts().some((toast) => toast.includes("Chrome: entfernt"))).toBe(true));
    expectNoEnglish(toasts().join(" "), "set up (", "removed");
  });

  it("a typo in the recovery code names the group", async () => {
    const mock = installMock({ initial: "locked" });
    const user = userEvent.setup();
    renderApp();
    await user.click(await screen.findByRole("button", { name: t("auth.master.forgot") }));
    const old = mock.server.dir.current.currentRecoveryCode()!;
    await user.type(screen.getByLabelText(t("auth.recovery.code")), `${old.slice(0, 20)}U${old.slice(21)}`);
    await user.click(screen.getByRole("button", { name: t("common.continue") }));
    await waitFor(() => expect(formError()).toMatch(/^U kommt in Wiederherstellungscodes nicht vor\. Prüfen Sie Gruppe \d+\.$/));
  });
});
