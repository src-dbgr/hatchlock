import { describe, expect, it } from "vitest";
import type { CsvPreview } from "../api/types";
import {
  csvFileProblem,
  csvReducer,
  duplicateLabel,
  importButtonLabel,
  importCount,
  importResultMessage,
  INITIAL_CSV_STATE,
  isAgeFile,
  isKeePass,
  isProtonPassEncrypted,
  keePassPercent,
  keePassSeconds,
  MAX_KEEPASS_BYTES,
  MAX_AGE_BYTES,
  MAX_PROTON_BYTES,
  MAX_CSV_BYTES,
  MAX_ENCRYPTED_JSON_BYTES,
  isPasswordProtectedJson,
  notImportedLine,
  previewSummary,
  zipNames,
  type CsvState,
} from "./csvImport";

/** A ZIP archive of empty stored files, as far as its names: local headers, central directory, end record. */
function zip(names: string[]): Uint8Array {
  const encoder = new TextEncoder();
  const parts: number[] = [];
  const central: number[] = [];
  const u16 = (out: number[], v: number) => out.push(v & 0xff, (v >>> 8) & 0xff);
  const u32 = (out: number[], v: number) => {
    u16(out, v & 0xffff);
    u16(out, (v >>> 16) & 0xffff);
  };
  for (const name of names) {
    const bytes = [...encoder.encode(name)];
    const offset = parts.length;
    u32(parts, 0x04034b50);
    for (let i = 0; i < 11; i++) u16(parts, 0); // version to uncompressed size: an empty stored file
    u16(parts, bytes.length);
    u16(parts, 0);
    parts.push(...bytes);
    u32(central, 0x02014b50);
    for (let i = 0; i < 12; i++) u16(central, 0);
    u16(central, bytes.length);
    for (let i = 0; i < 4; i++) u16(central, 0);
    u32(central, 0);
    u32(central, offset);
    central.push(...bytes);
  }
  const directory = parts.length;
  parts.push(...central);
  u32(parts, 0x06054b50);
  u32(parts, 0);
  u16(parts, names.length);
  u16(parts, names.length);
  u32(parts, central.length);
  u32(parts, directory);
  u16(parts, 0);
  return new Uint8Array(parts);
}

const preview = (over: Partial<CsvPreview> = {}): CsvPreview => ({
  format: "Chrome",
  count: 42,
  duplicates: 3,
  skipped: 1,
  warnings: ["line 7: no password – skipped"],
  notImported: [],
  items: [],
  ...over,
});

describe("csv dialog state", () => {
  const reading: CsvState = { step: "reading", fileName: "export.csv" };
  const shown: CsvState = { step: "preview", fileName: "export.csv", preview: preview(), duplicates: "skip", error: null };

  it("goes choose → reading → preview with duplicates skipped by default", () => {
    const s1 = csvReducer(INITIAL_CSV_STATE, { type: "fileChosen", fileName: "export.csv" });
    expect(s1).toEqual(reading);
    const s2 = csvReducer(s1, { type: "previewLoaded", preview: preview() });
    expect(s2).toEqual(shown);
  });

  it("ignores a preview that arrives after the user started over", () => {
    expect(csvReducer(INITIAL_CSV_STATE, { type: "previewLoaded", preview: preview() })).toBe(INITIAL_CSV_STATE);
  });

  it("switches the duplicate mode only in the preview", () => {
    expect(csvReducer(shown, { type: "setDuplicates", duplicates: "add" })).toMatchObject({ duplicates: "add" });
    expect(csvReducer(reading, { type: "setDuplicates", duplicates: "add" })).toBe(reading);
  });

  it("starts the import with the chosen mode, but not when nothing would be imported", () => {
    const added = csvReducer(shown, { type: "setDuplicates", duplicates: "add" });
    expect(csvReducer(added, { type: "importStarted" })).toMatchObject({ step: "importing", duplicates: "add" });
    const allDup: CsvState = { ...shown, preview: preview({ count: 2, duplicates: 2 }) };
    expect(csvReducer(allDup, { type: "importStarted" })).toBe(allDup);
  });

  it("keeps the preview after a failed import, starts over after a failed preview", () => {
    const importing = csvReducer(shown, { type: "importStarted" });
    expect(csvReducer(importing, { type: "failed", message: "line 3: bad" })).toEqual({ ...shown, error: "line 3: bad" });
    expect(csvReducer(reading, { type: "failed", message: "unknown format" })).toEqual({ step: "choose", error: "unknown format" });
  });

  it("resets", () => {
    expect(csvReducer(shown, { type: "reset" })).toBe(INITIAL_CSV_STATE);
  });
});

describe("csv file check", () => {
  it("accepts a .csv up to 5 MiB", () => {
    expect(csvFileProblem({ name: "Chrome Passwords.CSV", size: 100 })).toBeNull();
    expect(csvFileProblem({ name: "x.csv", size: MAX_CSV_BYTES })).toBeNull();
  });

  it("rejects empty, too large and other files", () => {
    expect(csvFileProblem({ name: "x.csv", size: 0 })).toBe("The file is empty.");
    expect(csvFileProblem({ name: "x.csv", size: MAX_CSV_BYTES + 1 })).toBe("The file is larger than 5 MiB.");
    expect(csvFileProblem({ name: "x.txt", size: 10 })).toBe("Choose a .json, .csv, .zip, .1pux or .kdbx file (or an encrypted export, .age or .pgp).");
    expect(csvFileProblem({ name: "x.json", size: 10 })).toBeNull();
    expect(csvFileProblem({ name: "x.json", size: MAX_ENCRYPTED_JSON_BYTES + 1 })).toBe("The file is larger than 5 MiB.");
  });

  it("accepts an encrypted export (.age) with room for the encryption overhead", () => {
    expect(csvFileProblem({ name: "hatchlock-vault-2026-12-05.csv.age", size: MAX_CSV_BYTES + 1000 })).toBeNull();
    expect(csvFileProblem({ name: "hatchlock-vault-2026-12-12.json.age", size: 60 * 1024 * 1024 })).toBeNull(); // with attachments
    expect(csvFileProblem({ name: "x.age", size: MAX_AGE_BYTES + 1 })).toBe(
      "The file is larger than 64 MiB, more than Hatchlock imports at once.",
    );
  });

  it("recognises a password-protected Bitwarden export by its bytes", () => {
    const bytes = (s: string) => new TextEncoder().encode(s);
    expect(isPasswordProtectedJson(bytes('{\n  "encrypted": true,\n  "passwordProtected": true,\n  "salt": "x"}'))).toBe(true);
    expect(isPasswordProtectedJson(bytes('﻿{"encrypted":true,"passwordProtected" : true}'))).toBe(true);
    expect(isPasswordProtectedJson(bytes('{"encrypted":true,"passwordProtected":false}'))).toBe(false);
    expect(isPasswordProtectedJson(bytes('{"encrypted":false,"items":[]}'))).toBe(false);
    expect(isPasswordProtectedJson(bytes('name,"passwordProtected": true'))).toBe(false);
  });

  it("accepts a Proton Pass export (.zip, .pgp) up to 16 MiB", () => {
    expect(csvFileProblem({ name: "Proton Pass_export_2026-12-01_1764547200.zip", size: MAX_CSV_BYTES * 2 })).toBeNull();
    expect(csvFileProblem({ name: "export.pgp", size: 1000 })).toBeNull();
    expect(csvFileProblem({ name: "x.zip", size: MAX_PROTON_BYTES + 1 })).toBe(
      "The file is larger than 16 MiB. Export again from Proton Pass without file attachments.",
    );
  });

  it("accepts a 1Password export (.1pux) up to 16 MiB", () => {
    expect(csvFileProblem({ name: "1PasswordExport-ABCDEFGHIJKLMNOPQRSTUVWXYZ-20261212.1pux", size: MAX_CSV_BYTES * 2 })).toBeNull();
    expect(csvFileProblem({ name: "x.1PUX", size: MAX_PROTON_BYTES + 1 })).toBe(
      "The file is larger than 16 MiB, more than Hatchlock imports at once. Move large attachments out of 1Password, or export one vault at a time.",
    );
  });

  it("recognises an encrypted Proton Pass export: OpenPGP, or a ZIP archive with data.pgp", () => {
    const bytes = (s: string) => new TextEncoder().encode(s);
    expect(isProtonPassEncrypted(bytes("-----BEGIN PGP MESSAGE-----\n\nwy4ECQMI\n"))).toBe(true);
    expect(isProtonPassEncrypted(new Uint8Array([0xc3, 0x0d, 0x04, 0x09, 0x03, 0x08]))).toBe(true); // binary SKESK
    expect(isProtonPassEncrypted(bytes("Éléments,url,password\n"))).toBe(false); // 0xC3 0x89: no SKESK
    expect(isProtonPassEncrypted(zip(["Proton Pass/", "Proton Pass/data.pgp"]))).toBe(true);
    expect(isProtonPassEncrypted(zip(["Proton Pass/", "Proton Pass/data.json"]))).toBe(false);
    expect(isProtonPassEncrypted(zip(["readme.txt"]))).toBe(false);
    expect(isProtonPassEncrypted(bytes('{"vaults":{}}'))).toBe(false);
    expect(isProtonPassEncrypted(bytes("name,url,username,password\n"))).toBe(false);
    expect(zipNames(zip(["a", "Proton Pass/files/b.pdf"]))).toEqual(["a", "Proton Pass/files/b.pdf"]);
    expect(zipNames(zip(["a"]).subarray(0, 30))).toBeNull();
  });

  it("recognises age files by their first line, binary or armored", () => {
    const bytes = (s: string) => new TextEncoder().encode(s);
    expect(isAgeFile(bytes("age-encryption.org/v1\n-> scrypt abc 18\n"))).toBe(true);
    expect(isAgeFile(bytes("\n-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n"))).toBe(true);
    expect(isAgeFile(bytes("folder,favorite,type,name\n"))).toBe(false);
    expect(isAgeFile(new Uint8Array(0))).toBe(false);
  });
});

describe("encrypted export in the import dialog", () => {
  const reading: CsvState = { step: "reading", fileName: "x.csv.age" };
  it("asks for the passphrase, keeps errors there, then shows the preview", () => {
    const asking = csvReducer(reading, { type: "encrypted", kind: "age" });
    expect(asking).toEqual({ step: "passphrase", fileName: "x.csv.age", kind: "age", error: null, checking: false, progress: null });
    const checking = csvReducer(asking, { type: "passphraseChecking" });
    expect(checking).toEqual({ ...asking, checking: true });
    const wrong = csvReducer(checking, { type: "passphraseFailed", message: "Wrong passphrase" });
    expect(wrong).toEqual({ ...asking, error: "Wrong passphrase" });
    const shown = csvReducer(csvReducer(wrong, { type: "passphraseChecking" }), { type: "previewLoaded", preview: preview() });
    expect(shown.step).toBe("preview");
    expect(csvReducer(INITIAL_CSV_STATE, { type: "encrypted", kind: "age" })).toBe(INITIAL_CSV_STATE);
  });
});

describe("a KeePass database in the import dialog", () => {
  const reading: CsvState = { step: "reading", fileName: "db.kdbx" };
  const key = { phase: "key", elapsedMillis: 600, estimateMillis: 1200 } as const;

  it("recognises KDBX (and KeePass 1) by its signature", () => {
    const kdbx = new Uint8Array([0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 1, 0, 4, 0]);
    expect(isKeePass(kdbx)).toBe(true);
    expect(isKeePass(new Uint8Array([0x03, 0xd9, 0xa2, 0x9a, 0x65, 0xfb, 0x4b, 0xb5]))).toBe(true);
    expect(isKeePass(new Uint8Array([0x03, 0xd9, 0xa2, 0x9a, 0x68, 0xfb, 0x4b, 0xb5]))).toBe(false);
    expect(isKeePass(new TextEncoder().encode("name,password\n"))).toBe(false);
    expect(isKeePass(kdbx.subarray(0, 7))).toBe(false);
  });

  it("accepts a .kdbx up to 40 MiB", () => {
    expect(csvFileProblem({ name: "Passwords.kdbx", size: MAX_KEEPASS_BYTES })).toBeNull();
    expect(csvFileProblem({ name: "old.KDB", size: 100 })).toBeNull(); // the server gives the advice
    expect(csvFileProblem({ name: "Passwords.kdbx", size: MAX_KEEPASS_BYTES + 1 })).toMatch(/larger than 40 MiB/);
  });

  it("shows the progress of the job, and a cancel goes back without an error", () => {
    const asking = csvReducer(reading, { type: "encrypted", kind: "keepass" });
    const checking = csvReducer(asking, { type: "passphraseChecking" });
    const progressing = csvReducer(checking, { type: "keePassProgress", progress: key });
    expect(progressing).toMatchObject({ step: "passphrase", checking: true, progress: key });
    expect(csvReducer(asking, { type: "keePassProgress", progress: key })).toBe(asking);
    expect(csvReducer(progressing, { type: "cancelled" })).toEqual(asking);

    const shown = csvReducer(progressing, { type: "previewLoaded", preview: preview() });
    const importing = csvReducer(shown, { type: "importStarted" });
    expect(csvReducer(importing, { type: "keePassProgress", progress: key })).toMatchObject({ step: "importing", progress: key });
    expect(csvReducer(importing, { type: "cancelled" })).toEqual(shown);
  });

  it("turns the progress into a share and seconds", () => {
    expect(keePassPercent(key)).toBe(50);
    expect(keePassPercent({ ...key, elapsedMillis: 5000 })).toBe(95);
    expect(keePassPercent({ ...key, phase: "starting" })).toBe(0);
    expect(keePassPercent({ ...key, phase: "reading" })).toBe(100);
    expect(keePassSeconds(key)).toBe(1);
    expect(keePassSeconds({ ...key, estimateMillis: 9600 })).toBe(10);
  });
});

describe("csv texts", () => {
  it("counts entries to import", () => {
    expect(importCount(preview(), "skip")).toBe(39);
    expect(importCount(preview(), "add")).toBe(42);
    expect(importButtonLabel(preview(), "skip")).toBe("Import 39 entries");
    expect(importButtonLabel(preview({ count: 1, duplicates: 0 }), "skip")).toBe("Import 1 entry");
    expect(importButtonLabel(preview({ count: 0, duplicates: 0 }), "skip")).toBe("Nothing to import");
  });

  it("summarises the preview", () => {
    expect(previewSummary(preview())).toBe("42 entries found · 3 already in the vault · 1 row skipped");
    expect(previewSummary(preview({ count: 1, duplicates: 0, skipped: 0 }))).toBe("1 entry found");
    expect(previewSummary(preview({ skipped: 2, duplicates: 0 }))).toBe("42 entries found · 2 rows skipped");
  });

  it("names what is not taken over with the rows or items affected", () => {
    expect(notImportedLine({ what: "Custom fields (column fields)", count: 5, unit: "row" })).toBe("Custom fields (column fields): 5 rows");
    expect(notImportedLine({ what: "Passkeys", count: 1, unit: "item" })).toBe("Passkeys: 1 item");
  });

  it("marks duplicates according to the mode", () => {
    expect(duplicateLabel(false, "skip")).toBeNull();
    expect(duplicateLabel(true, "skip")).toBe("Duplicate – skipped");
    expect(duplicateLabel(true, "add")).toBe("Duplicate – added again");
  });

  it("formats the import result", () => {
    expect(importResultMessage({ imported: 2, duplicatesSkipped: 0, skipped: 0, warnings: [], generated: 1 })).toBe(
      "2 entries imported (1 restored as generated).",
    );
    expect(importResultMessage({ imported: 39, duplicatesSkipped: 3, skipped: 1, warnings: ["w"], generated: 0 })).toBe(
      "39 entries imported. 3 duplicates skipped, 1 unusable row skipped, 1 warning.",
    );
    expect(importResultMessage({ imported: 1, duplicatesSkipped: 0, skipped: 0, warnings: [], generated: 0 })).toBe("1 entry imported.");
    expect(importResultMessage({ imported: 0, duplicatesSkipped: 1, skipped: 2, warnings: [], generated: 0 })).toBe(
      "0 entries imported. 1 duplicate skipped, 2 unusable rows skipped.",
    );
  });
});
