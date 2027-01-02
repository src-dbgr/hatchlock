import { createContext, useContext } from "react";
import type { RekeyAnswer, StateInfo } from "./api/types";
import type { SecretClipboard } from "./lib/clipboard";
import type { RekeyEvent } from "./lib/rekeyRecord";

export type ToastTone = "info" | "success" | "error";

/** A button in a toast, e.g. Undo after a move to the trash. */
export interface ToastAction {
  label: string;
  onSelect: () => void;
}

/** A decision on another computer's re-key that the app waits for. */
export interface WatchedRekey {
  vault: string;
  decision: "take" | "keep";
  first: RekeyAnswer;
  /** The vault was taken over, as this page knows from before it was loaded anew: only the details are asked for. */
  known: boolean;
}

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
  trackRekey: (vault: string, event: RekeyEvent) => void;
  /** Another vault of this computer was renamed, or deleted (null). */
  vaultRenamed: (from: string, to: string | null) => void;
  /** The dialog of a decision is gone: the app waits for the outcome and tells it. */
  waitForRekey: (decision: WatchedRekey) => void;
  /** Re-reads GET /api/state and shows the matching screen (after switching vaults). */
  reload: () => Promise<void>;
}

export const AppContext = createContext<AppServices | null>(null);

export function useApp(): AppServices {
  const value = useContext(AppContext);
  if (value === null) throw new Error("AppContext missing");
  return value;
}
