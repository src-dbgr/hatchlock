import { useState, type FormEvent } from "react";
import { api } from "../api/client";
import type { TagRename } from "../api/types";
import { LIMITS, parseTags } from "../lib/entryModel";
import { useI18n } from "../i18n";
import { Dialog } from "./Dialog";
import { FormActions, SubmitProblem, useSubmit } from "./EntryDialogs";
import { TextField } from "./Field";

/** Renames a tag on every entry that has it, in one step on the server (the trash included). */
export function RenameTagDialog({ tag, count, onClose, onRenamed }: { tag: string; count: number; onClose: () => void; onRenamed: (result: TagRename) => void }) {
  const { t } = useI18n();
  const [name, setName] = useState(tag);
  const { busy, error, setError, refused, submit } = useSubmit(() => api.renameTag(tag, name.trim().normalize("NFC")), onRenamed);
  const trimmed = name.trim().normalize("NFC");

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (trimmed === "") return setError(t("vault.renameTag.enterName"));
    if (trimmed.includes(",")) return setError(t("vault.renameTag.noComma"));
    const problem = parseTags(trimmed).problem;
    if (problem) return setError(problem);
    if (trimmed === tag) return onClose();
    void submit();
  };

  return (
    <Dialog
      title={t("vault.renameTag.title", { tag })}
      onClose={onClose}
      busy={busy}
      dirty={trimmed !== tag}
      description={t("vault.renameTag.description", { count })}
    >
      <form onSubmit={onSubmit} noValidate className="form">
        <TextField
          label={t("vault.renameTag.newName")}
          value={name}
          onChange={setName}
          maxLength={LIMITS.tag}
          required
          autoFocus
          invalid={trimmed === ""}
          hint={t("vault.renameTag.hint")}
        />
        <SubmitProblem error={error} refused={refused} copies={() => []} />
        <FormActions busy={busy} label={t("common.rename")} busyLabel={t("vault.renameTag.renaming")} onCancel={onClose} />
      </form>
    </Dialog>
  );
}
