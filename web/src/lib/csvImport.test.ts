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
  MAX_CSV_BYTES,
  previewSummary,
  type CsvState,
} from "./csvImport";

const preview = (over: Partial<CsvPreview> = {}): CsvPreview => ({
  format: "Chrome",
  count: 42,
  duplicates: 3,
  skipped: 1,
  warnings: ["line 7: no password – skipped"],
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
    expect(csvFileProblem({ name: "x.json", size: 10 })).toBe("Choose a .csv file.");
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

  it("marks duplicates according to the mode", () => {
    expect(duplicateLabel(false, "skip")).toBeNull();
    expect(duplicateLabel(true, "skip")).toBe("Duplicate – skipped");
    expect(duplicateLabel(true, "add")).toBe("Duplicate – added again");
  });

  it("formats the import result", () => {
    expect(importResultMessage({ imported: 39, duplicatesSkipped: 3, skipped: 1, warnings: ["w"] })).toBe(
      "39 entries imported. 3 duplicates skipped, 1 unusable row skipped, 1 warning.",
    );
    expect(importResultMessage({ imported: 1, duplicatesSkipped: 0, skipped: 0, warnings: [] })).toBe("1 entry imported.");
    expect(importResultMessage({ imported: 0, duplicatesSkipped: 1, skipped: 2, warnings: [] })).toBe(
      "0 entries imported. 1 duplicate skipped, 2 unusable rows skipped.",
    );
  });
});
