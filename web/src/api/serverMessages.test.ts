import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { de } from "../i18n/de";
import { en } from "../i18n/en";
import { formatNumber, LANGUAGES, setLanguage } from "../i18n";
import { ApiError, exportWarnings } from "./client";
import { KNOWN_REASONS, noticeText, serverText, VARIANTS, type MessageData } from "./serverMessages";

const API_MD = resolve(dirname(fileURLToPath(import.meta.url)), "../../../docs/API.md");

/** The codes of docs/API.md, "Message codes": every code the server sends (the server's test checks the same list). */
function documentedCodes(): string[] {
  const api = readFileSync(API_MD, "utf8");
  const from = api.indexOf("\n## Message codes\n");
  const to = api.indexOf("\n## ", from + 1);
  expect(from).toBeGreaterThan(0);
  return [...api.slice(from, to).matchAll(/^\| `([A-Z][A-Z0-9_]+)` \|/gm)].map((m) => m[1]!);
}

/** A value for every field a message names (docs/API.md), as the server would send it. */
const SAMPLE: MessageData = {
  line: 7,
  fields: 6,
  header: 5,
  count: 2,
  max: 40,
  passkeys: 1,
  devices: 2,
  open: 3,
  min: 5,
  length: 3,
  group: 3,
  groups: [2, 5],
  item: 4,
  title: "Mail",
  label: "PIN",
  labels: "“PIN”, “Code”",
  name: "secret",
  part: "issuer",
  file: "/home/me/pwned.txt",
  folder: "backups",
  column: "Folder",
  columns: ["createTime", "modifyTime"],
  key: "items",
  detail: "line 1, column 2",
  bytes: 70_000,
  partBytes: 60_000,
  size: 2_000_000,
  left: 1000,
  needed: 256,
  total: 512,
  used: 400,
  bits: 64,
  value: 1,
  parameter: "kdfIterations",
  format: 8,
  version: "3.0.0",
  tag: "work",
  from: "note",
  to: "login",
  kind: "note",
  type: 99,
  field: "hatchlock-kind",
  state: "LOCKED",
  cause: { reason: "OTP_DIGITS" },
  browser: "Chrome",
  manifest: "/home/me/.config/google-chrome/NativeMessagingHosts/app.hatchlock.bridge.json",
  path: "/opt/hatchlock",
  owner: "bob",
  groupName: "users",
  exception: "IOException",
  relay: "/opt/other/bin/hatchlock-bridge",
};

/** Every combination of variant values a code has (the code alone if it has none). */
function variantsOf(code: string): MessageData[] {
  if (code === "RECOVERY_CODE_TYPO") {
    return [
      { problem: "LENGTH", length: 20 },
      { problem: "CHARACTER" },
      { problem: "CHARACTER", group: 2 },
      { problem: "CHARACTER", letterU: true },
      { problem: "CHARACTER", letterU: true, group: 2 },
      { problem: "CHECKSUM" },
      { problem: "CHECKSUM", group: 4 },
    ];
  }
  let combos: Record<string, unknown>[] = [{}];
  for (const [field, values] of Object.entries(VARIANTS[code] ?? {})) {
    const presence = values.length === 1 && values[0] === field;
    const options: unknown[] = presence ? [undefined, SAMPLE[field] ?? true] : [...values];
    if (code === "VAULT_READ_ONLY" && field === "what") options.unshift(undefined);
    combos = combos.flatMap((c) => options.map((v) => (v === undefined ? c : { ...c, [field]: v })));
  }
  return combos.filter((c) => code !== "VAULT_READ_ONLY" || (c["readOnly"] === "NOT_WRITABLE") === (c["what"] !== undefined));
}

afterAll(() => setLanguage("en"));

describe("the texts of the server's message codes", () => {
  const codes = documentedCodes();

  it("documents every code once, and the app knows every documented code and no other", () => {
    expect(new Set(codes).size).toBe(codes.length);
    expect([...KNOWN_REASONS].sort()).toEqual([...codes].sort());
  });

  it("has a text for every known code and every variant in every language: no known code falls back to English", async () => {
    for (const language of LANGUAGES) {
      await setLanguage(language);
      const fallsBack: string[] = [];
      for (const code of codes) {
        for (const variant of variantsOf(code)) {
          const text = serverText(code, { ...SAMPLE, ...variant });
          if (text === null) fallsBack.push(`${code} ${JSON.stringify(variant)}`);
          else expect(text, `${language} ${code} ${JSON.stringify(variant)}`).not.toMatch(/[{}]/);
        }
      }
      expect(fallsBack, language).toEqual([]);
    }
  });

  it("has no text for a variant the server does not send", () => {
    const variantKeys = Object.keys(en).filter((k) => k.startsWith("server.") && k.split(".").length > 2);
    for (const key of variantKeys) {
      const [, code, ...rest] = key.split(".");
      if (code === "where") continue;
      const fields = Object.entries(VARIANTS[code!] ?? {});
      expect(fields.length, key).toBeGreaterThan(0);
      for (const value of rest) {
        expect(fields.some(([field, values]) => values.includes(value) || field === value), key).toBe(true);
      }
    }
  });

  it("speaks German with German language, in Swiss spelling and formal address", async () => {
    await setLanguage("de");
    expect(serverText("RECOVERY_CODE_CONFIRMATION", { groups: [2, 5] })).toBe(
      "Die Gruppen 2 und 5 stimmen nicht mit dem Wiederherstellungscode überein. Prüfen Sie, was Sie notiert haben.",
    );
    expect(serverText("RECOVERY_CODE_CONFIRMATION", { groups: [3] })).toMatch(/^Gruppe 3 stimmt nicht/);
    expect(serverText("RECOVERY_CODE_TYPO", { problem: "CHECKSUM", group: 4 })).toBe(
      "Dieser Wiederherstellungscode enthält einen Tippfehler. Prüfen Sie Gruppe 4.",
    );
    expect(serverText("ROW_OTP_INVALID", { line: 5, cause: { reason: "OTP_KEY_LENGTH", min: 16, max: 128, length: 3 } })).toBe(
      "Zeile 5: Einmalcode nicht importiert. Der Schlüssel muss 16 bis 128 Zeichen haben (A–Z, 2–7), nicht 3.",
    );
    expect(serverText("ITEM_IN_TRASH", { item: 2, title: "Mail" })).toBe("Element 2 (Mail): im Bitwarden-Papierkorb, übersprungen.");
    expect(serverText("NOT_A_LOGIN", { title: "Visa", kind: "card" })).toContain("von der Art Zahlungskarte");
    expect(serverText("ATTACHMENTS_FULL", { left: 1234567 })).toContain(formatNumber(1234567)); // for the locale
    for (const [key, message] of Object.entries(de).filter(([k]) => k.startsWith("server."))) {
      const texts = typeof message === "string" ? [message] : [message.one, message.other];
      for (const text of texts) {
        expect(text, key).not.toContain("ß");
        expect(text, key).not.toMatch(/\b(du|dein|deine)\b/i);
      }
    }
  });

  it("shows the English message of the server for a code it does not know, or with a value missing", async () => {
    await setLanguage("de");
    expect(serverText("A_CODE_OF_A_LATER_VERSION", {})).toBeNull();
    expect(serverText("UNFINISHED_TRANSACTION", {})).toBeNull(); // {name} missing: an older server
    expect(new ApiError(400, "Something new.", "A_CODE_OF_A_LATER_VERSION").message).toBe("Something new.");
    expect(new ApiError(400, "Something.", null).message).toBe("Something.");
    expect(noticeText({ reason: "MOCK_ONLY", data: { line: 3 }, message: "line 3: odd – skipped" })).toBe("line 3: odd – skipped");
  });

  it("shows the English message when a nested cause has no text in this version, never a message without its reason", async () => {
    await setLanguage("de");
    const unknownProblem = { reason: "INSTALLATION_PATH", path: "/Applications/Hatchlock.app", problem: "aCheckOfALaterVersion" };
    expect(serverText("HOSTS_INSTALLATION_REFUSED", { os: "mac", cause: unknownProblem })).toBeNull();
    expect(serverText("HOST_NOT_SET_UP", { browser: "Chrome", cause: { reason: "A_CODE_OF_A_LATER_VERSION" } })).toBeNull();
    const english = "Chrome: not set up. /x is checked in a new way.";
    expect(noticeText({ reason: "HOST_NOT_SET_UP", data: { browser: "Chrome", cause: unknownProblem }, message: english })).toBe(english);
    // a known cause is shown in the text, and a code whose cause is optional still has a text without one
    expect(
      serverText("HOSTS_INSTALLATION_REFUSED", {
        os: "mac",
        cause: { reason: "INSTALLATION_PATH", path: "/Users/me/Downloads/Hatchlock.app", problem: "notInApplications" },
      }),
    ).toMatch(/^\/Users\/me\/Downloads\/Hatchlock\.app liegt nicht in \/Applications/);
    expect(serverText("ITEM_BREAKS_RULE", { item: 2, title: "Mail" })).toBe("Element 2 (Mail): nicht importiert.");
  });

  it("puts the text of the code into the error, the English message stays beside it", async () => {
    await setLanguage("de");
    const err = new ApiError(400, "This recovery code has a typo. Check group 3.", "RECOVERY_CODE_TYPO", {
      problem: "CHECKSUM",
      group: 3,
    });
    expect(err.message).toBe("Dieser Wiederherstellungscode enthält einen Tippfehler. Prüfen Sie Gruppe 3.");
    expect(err.serverMessage).toBe("This recovery code has a typo. Check group 3.");
    expect(err.data).toEqual({ problem: "CHECKSUM", group: 3 });
  });

  it("reads the warnings of a complete export from X-Export-Notices, else X-Export-Warnings", async () => {
    await setLanguage("de");
    const notices = encodeURIComponent(
      JSON.stringify([{ reason: "EXPORT_TITLE_TOO_LONG", data: { title: "Mail" }, message: "Mail: the title is longer than Bitwarden imports" }]),
    );
    const warnings = encodeURIComponent(JSON.stringify(["Mail: the title is longer than Bitwarden imports"]));
    expect(exportWarnings(notices, warnings)).toEqual(["Mail: Der Titel ist länger, als Bitwarden importiert."]);
    expect(exportWarnings(null, warnings)).toEqual(["Mail: the title is longer than Bitwarden imports"]);
    expect(exportWarnings("%E0%A4%A", warnings)).toEqual(["Mail: the title is longer than Bitwarden imports"]);
  });
});
