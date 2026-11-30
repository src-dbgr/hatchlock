import { describe, expect, it } from "vitest";
import { isValidVaultName, vaultNameProblem } from "./vaultName";

describe("vault names", () => {
  it("accepts valid names", () => {
    for (const n of ["vault", "work", "a", "0", "my-vault_2", "a".repeat(40)]) {
      expect(isValidVaultName(n)).toBe(true);
      expect(vaultNameProblem(n)).toBeNull();
    }
  });

  it("rejects invalid names with a reason", () => {
    expect(vaultNameProblem("")).toBe("Enter a name.");
    expect(vaultNameProblem("a".repeat(41))).toBe("At most 40 characters.");
    expect(vaultNameProblem("Work")).toBe("Use lowercase letters only.");
    expect(vaultNameProblem("-work")).toBe("Start with a letter or digit.");
    expect(vaultNameProblem("_x")).toBe("Start with a letter or digit.");
    expect(vaultNameProblem("my vault")).toBe("Only a–z, 0–9, - and _ are allowed.");
    expect(vaultNameProblem("über")).toBe("Only a–z, 0–9, - and _ are allowed.");
    expect(vaultNameProblem("a.b")).toBe("Only a–z, 0–9, - and _ are allowed.");
    expect(isValidVaultName("work\n")).toBe(false);
  });
});
