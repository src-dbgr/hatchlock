import { serverText } from "../api/serverMessages";
import type { LeakCheck } from "../api/types";
import { t } from "../i18n";

/**
 * The notice after a new master or export passphrase was accepted although its leak check was skipped (the
 * remembered Pwned Passwords file cannot be used, DESIGN.md §6.2); null if it was checked or there is no file.
 */
export function leakCheckNotice(check: LeakCheck | undefined): string | null {
  if (check?.kind !== "skipped") return null;
  const reason = serverText("BREACH_FILE_INVALID", { problem: check.problem, file: check.file }) ?? "";
  return t("auth.leakCheck.skipped", { reason });
}
