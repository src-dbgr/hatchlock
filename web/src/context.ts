import { createContext, useContext } from "react";
import type { StateInfo } from "./api/types";
import type { SecretClipboard } from "./lib/clipboard";

export type ToastTone = "info" | "success" | "error";

export interface AppServices {
  info: StateInfo;
  clipboard: SecretClipboard;
  notify: (text: string, tone?: ToastTone) => void;
  /** Global API error handling: 423/403/503/network change the screen, others show a toast. */
  handleError: (err: unknown) => void;
  lock: (reason: "manual" | "idle") => Promise<void>;
  quit: () => Promise<void>;
  /** Re-reads GET /api/state without changing the screen. */
  refreshInfo: () => Promise<void>;
  /** Re-reads GET /api/state and shows the matching screen (after switching vaults). */
  reload: () => Promise<void>;
}

export const AppContext = createContext<AppServices | null>(null);

export function useApp(): AppServices {
  const value = useContext(AppContext);
  if (value === null) throw new Error("AppContext missing");
  return value;
}
