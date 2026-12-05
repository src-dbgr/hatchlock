import { describe, expect, it } from "vitest";
import { confirmsVaultName, exportedMessage, exportFileName, exportMediaType, isExportPassphraseError } from "./export";

describe("export naming", () => {
  it("names the file after the vault and the local date", () => {
    const date = new Date(2026, 11, 5, 23, 30); // local time
    expect(exportFileName("vault", date, "encrypted")).toBe("hatchlock-vault-2026-12-05.csv.age");
    expect(exportFileName("work", new Date(2027, 0, 9), "plain")).toBe("hatchlock-work-2027-01-09.csv");
  });

  it("uses binary for the encrypted file and CSV for the plain one", () => {
    expect(exportMediaType("encrypted")).toBe("application/octet-stream");
    expect(exportMediaType("plain")).toBe("text/csv");
  });

  it("tells how many entries went into which file", () => {
    expect(exportedMessage(1, "x.csv")).toBe("Exported 1 entry to x.csv (in your downloads).");
    expect(exportedMessage(3, "y.csv.age")).toBe("Exported 3 entries to y.csv.age (in your downloads).");
  });

  it("needs the exact vault name for a plain export", () => {
    expect(confirmsVaultName(" vault ", "vault")).toBe(true);
    expect(confirmsVaultName("Vault", "vault")).toBe(false);
    expect(confirmsVaultName("", "vault")).toBe(false);
  });
});

describe("export errors", () => {
  it("puts only errors about the export passphrase under its field", () => {
    expect(isExportPassphraseError("The export passphrase is required")).toBe(true);
    expect(isExportPassphraseError("The export passphrase needs at least 12 characters; several random words are best")).toBe(true);
    expect(isExportPassphraseError("The master passphrase is required")).toBe(false);
    expect(isExportPassphraseError("Request body is not a valid frame")).toBe(false);
  });
});
