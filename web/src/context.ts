import { createContext, useContext } from "react";
import type { StateInfo } from "./api/types";
import type { SecretClipboard } from "./lib/clipboard";

export type ToastTone = "info" | "success" | "error";

/** A button in a toast, e.g. Undo after a move to the trash. */
export interface ToastAction {
  label: string;
  onSelect: () => void;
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
  /** Re-reads GET /api/state and shows the matching screen (after switching vaults). */
  reload: () => Promise<void>;
}

export const AppContext = createContext<AppServices | null>(null);

export function useApp(): AppServices {
  const value = useContext(AppContext);
  if (value === null) throw new Error("AppContext missing");
  return value;
}
