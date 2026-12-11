import { t } from "../i18n";

/** docs/API.md "Vaults": 1–40 characters from a-z, 0-9, - and _, starting with a letter or digit. */
export const VAULT_NAME_PATTERN = /^[a-z0-9][a-z0-9_-]{0,39}$/;

/** The naming rule, in the current language. */
export function vaultNameRule(): string {
  return t("app.vaultName.rule");
}


/** Returns a short problem description, or null if the name is valid. */
export function vaultNameProblem(name: string): string | null {
  if (name === "") return t("app.vaultName.empty");
  if (name.length > 40) return t("app.vaultName.tooLong");
  if (/[A-Z]/.test(name) && VAULT_NAME_PATTERN.test(name.toLowerCase())) return t("app.vaultName.lowercase");
  if (!/^[a-z0-9_-]*$/.test(name)) return t("app.vaultName.characters");
  if (!VAULT_NAME_PATTERN.test(name)) return t("app.vaultName.start");
  return null;
}

export function isValidVaultName(name: string): boolean {
  return VAULT_NAME_PATTERN.test(name);
}
