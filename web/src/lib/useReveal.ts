import { useCallback, useEffect, useRef, useState } from "react";

export const REVEAL_MS = 10_000;

export interface Revealed {
  key: string;
  value: string;
}

/**
 * Holds at most one shown password, for at most REVEAL_MS. It is also dropped when the
 * tab is hidden and when the component unmounts (lock, quit, entry deleted); a password
 * that arrives after unmount is ignored, so no timer is left behind.
 */
export function useReveal() {
  const [revealed, setRevealed] = useState<Revealed | null>(null);
  const timer = useRef<number | undefined>(undefined);
  const mounted = useRef(true);

  const hide = useCallback(() => {
    window.clearTimeout(timer.current);
    timer.current = undefined;
    setRevealed(null);
  }, []);

  const show = useCallback(
    (key: string, value: string) => {
      if (!mounted.current) return;
      window.clearTimeout(timer.current);
      setRevealed({ key, value });
      timer.current = window.setTimeout(hide, REVEAL_MS);
    },
    [hide],
  );

  useEffect(() => {
    mounted.current = true;
    const onVisibility = () => {
      if (document.visibilityState === "hidden") hide();
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      mounted.current = false;
      document.removeEventListener("visibilitychange", onVisibility);
      window.clearTimeout(timer.current);
      timer.current = undefined;
    };
  }, [hide]);

  return { revealed, show, hide };
}
