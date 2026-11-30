/** docs/API.md "Vaults": 1–40 characters from a-z, 0-9, - and _, starting with a letter or digit. */
export const VAULT_NAME_PATTERN = /^[a-z0-9][a-z0-9_-]{0,39}$/;

export const VAULT_NAME_RULE = "1–40 characters: a–z, 0–9, - and _, starting with a letter or digit.";

/** Returns a short problem description, or null if the name is valid. */
export function vaultNameProblem(name: string): string | null {
  if (name === "") return "Enter a name.";
  if (name.length > 40) return "At most 40 characters.";
  if (/[A-Z]/.test(name) && VAULT_NAME_PATTERN.test(name.toLowerCase())) return "Use lowercase letters only.";
  if (!/^[a-z0-9_-]*$/.test(name)) return "Only a–z, 0–9, - and _ are allowed.";
  if (!VAULT_NAME_PATTERN.test(name)) return "Start with a letter or digit.";
  return null;
}

export function isValidVaultName(name: string): boolean {
  return VAULT_NAME_PATTERN.test(name);
}
