// @vitest-environment jsdom
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { detectLanguage, getLanguage, LANGUAGE_KEY, setLanguage, t } from "../i18n";
import { formatDuration } from "../lib/format";
import { installMock, renderApp, SAMPLE_MASTER, waitForVault } from "./harness";

afterEach(() => window.localStorage.clear());

describe("language", () => {
  it("follows the browser language and sets <html lang>", async () => {
    vi.stubGlobal("navigator", { ...navigator, languages: ["de-CH", "en"] });
    await setLanguage(null);
    expect(getLanguage()).toBe("de");
    expect(document.documentElement.lang).toBe("de");
    expect(window.localStorage.getItem(LANGUAGE_KEY)).toBeNull();

    vi.stubGlobal("navigator", { ...navigator, languages: ["fr-FR"] });
    await setLanguage(null);
    expect(getLanguage()).toBe("en"); // no catalog: English
    expect(document.documentElement.lang).toBe("en");
  });

  it("picks plural forms and formats numbers for the language", async () => {
    await setLanguage("de");
    expect(formatDuration(60)).toBe("1 Minute");
    expect(formatDuration(300)).toBe("5 Minuten");
    expect(t("app.duration.seconds", { count: 1 })).toBe("1 Sekunde");
    await setLanguage("en");
    expect(formatDuration(60)).toBe("1 minute");
    expect(formatDuration(90)).toBe("90 seconds");
  });

  it("switches the unlock screen to German in the footer, saves the choice and goes back to the browser language", async () => {
    installMock({ initial: "locked" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });

    await user.selectOptions(screen.getByLabelText("Language"), "Deutsch");
    expect(await screen.findByRole("heading", { name: /entsperren/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Entsperren" })).toBeTruthy();
    expect(screen.getByLabelText("Master-Passwort")).toBeTruthy();
    expect(screen.getByRole("button", { name: /App beenden/ })).toBeTruthy();
    expect(document.documentElement.lang).toBe("de");
    expect(window.localStorage.getItem(LANGUAGE_KEY)).toBe("de");

    await user.selectOptions(screen.getByLabelText("Sprache"), "auto");
    expect(await screen.findByRole("button", { name: "Unlock" })).toBeTruthy();
    expect(window.localStorage.getItem(LANGUAGE_KEY)).toBeNull();
    expect(document.documentElement.lang).toBe("en");
  });

  it("keeps the saved language when the page opens again", async () => {
    window.localStorage.setItem(LANGUAGE_KEY, "de");
    expect(detectLanguage(["en-US"])).toBe("en"); // the browser says English, the saved choice wins
    await setLanguage("de");
    installMock({ initial: "locked" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /entsperren/ });
    await user.type(screen.getByLabelText("Master-Passwort"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Entsperren" }));
    await screen.findByRole("heading", { name: /Passwörter/ });
  });

  it("renders the vault in German", async () => {
    await setLanguage("de");
    installMock();
    renderApp();
    await screen.findByRole("heading", { name: /Passwörter/ });
    expect(screen.getByRole("button", { name: /Neuer Eintrag/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Sperren/ })).toBeTruthy();
    expect(await screen.findByLabelText("Einträge durchsuchen")).toBeTruthy(); // after the entries have loaded
    expect(screen.getByText(/Sperrt nach 5 Minuten ohne Aktivität/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /New entry/ })).toBeNull();

    // switching in the footer renders the open screen again, without reloading it
    const user = userEvent.setup();
    await user.selectOptions(screen.getByLabelText("Sprache"), "English");
    await waitForVault();
    expect(screen.getByRole("button", { name: /New entry/ })).toBeTruthy();
  });

  it("renders the create screen in German", async () => {
    await setLanguage("de");
    installMock({ initial: "uninitialized" });
    renderApp();
    await screen.findByRole("heading", { name: /Tresor .* erstellen/ });
    expect(screen.getByLabelText("Master-Passwort")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Passphrase vorschlagen" })).toBeTruthy();
    await waitFor(() => expect(screen.getByRole("button", { name: /Weiter: Ihr Wiederherstellungscode/ })).toBeTruthy());
  });
});
