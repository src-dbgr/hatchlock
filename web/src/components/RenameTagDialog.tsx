import { useState, type FormEvent } from "react";
import { api } from "../api/client";
import type { TagRename } from "../api/types";
import { LIMITS, parseTags } from "../lib/entryModel";
import { Dialog } from "./Dialog";
import { FormActions, SubmitProblem, useSubmit } from "./EntryDialogs";
import { TextField } from "./Field";

/** Renames a tag on every entry that has it, in one step on the server (the trash included). */
export function RenameTagDialog({ tag, count, onClose, onRenamed }: { tag: string; count: number; onClose: () => void; onRenamed: (result: TagRename) => void }) {
  const [name, setName] = useState(tag);
  const { busy, error, setError, refused, submit } = useSubmit(() => api.renameTag(tag, name.trim().normalize("NFC")), onRenamed);
  const trimmed = name.trim().normalize("NFC");

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (trimmed === "") return setError("Enter the new name.");
    if (trimmed.includes(",")) return setError("A tag cannot contain a comma.");
    const problem = parseTags(trimmed).problem;
    if (problem) return setError(problem);
    if (trimmed === tag) return onClose();
    void submit();
  };

  return (
    <Dialog
      title={`Rename tag ${tag}`}
      onClose={onClose}
      busy={busy}
      dirty={trimmed !== tag}
      description={count === 1 ? "The new name replaces the tag on the entry that has it." : `The new name replaces the tag on all ${count} entries that have it.`}
    >
      <form onSubmit={onSubmit} noValidate className="form">
        <TextField
          label="New name"
          value={name}
          onChange={setName}
          maxLength={LIMITS.tag}
          required
          autoFocus
          invalid={trimmed === ""}
          hint="If an entry has a tag with this name already, it keeps it once."
        />
        <SubmitProblem error={error} refused={refused} copies={() => []} />
        <FormActions busy={busy} label="Rename" busyLabel="Renaming…" onCancel={onClose} />
      </form>
    </Dialog>
  );
}
