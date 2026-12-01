import { takeTrimmedKeyFile } from "./unlockFrame";

/** A key file is small ("spmk1:" + 48 characters); anything much larger is the wrong file. */
export const MAX_KEY_FILE_SIZE = 4096;

/** Reads the chosen key file into trimmed bytes (the caller zeroes them), or "missing" / "invalid". */
export async function readKeyFileInput(input: HTMLInputElement | null): Promise<Uint8Array<ArrayBuffer> | "missing" | "invalid"> {
  const file = input?.files?.[0];
  if (!file) return "missing";
  if (file.size > MAX_KEY_FILE_SIZE) return "invalid";
  return takeTrimmedKeyFile(new Uint8Array(await file.arrayBuffer()));
}
