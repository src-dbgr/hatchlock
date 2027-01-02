import { createContext, useContext } from "react";
import type { RekeyAnswer, StateInfo } from "./api/types";
import type { SecretClipboard } from "./lib/clipboard";

export type ToastTone = "info" | "success" | "error";

/** A button in a toast, e.g. Undo after a move to the trash. */
export interface ToastAction {
  label: string;
  onSelect: () => void;
}

export type RekeyEvent =
  /** The request goes out. */
  | { kind: "sent" }
  /** It goes on under this id. */
  | { kind: "running"; job: string }
  /** The outcome was told, or nothing was changed. */
  | { kind: "over" }
  /** The lock screen has to say that the master passphrase is (or may be) another one. */
  | { kind: "changed"; changed: "taken" | "unknown" }
  /** The dialog is gone: the app tells the outcome. */
  | { kind: "wait"; answer: RekeyAnswer };

export interface AppServices {
  info: StateInfo;
  clipboard: SecretClipboard;
  notify: (text: string, tone?: ToastTone, action?: ToastAction | null) => void;
  /** Global API error handling: 423/403/503/network change the screen, others show a toast. */
  handleError: (err: unknown) => void;
  lock: (reason: "manual" | "idle") => Promise<void>;
  quit: () => Promise<void>;
  /** Re-reads GET /api/state without changing the screen. */
  refreshInfo: () => Promise<void>;
  /** A join of a synced vault goes on, and the dialog that waited for it is gone: the app waits for it instead. */
  waitForJoin: () => void;
  /** Follows a decision on another computer's re-key, which outlives its dialog and the page. */
  trackRekey: (event: RekeyEvent) => void;
  /** Re-reads GET /api/state and shows the matching screen (after switching vaults). */
  reload: () => Promise<void>;
}

export const AppContext = createContext<AppServices | null>(null);

export function useApp(): AppServices {
  const value = useContext(AppContext);
  if (value === null) throw new Error("AppContext missing");
  return value;
}
