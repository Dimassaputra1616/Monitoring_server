"use client";

import { useEffect, useRef } from "react";

/**
 * Periodically invokes `callback` only when `enabled` is true and the browser tab is visible.
 * Automatically triggers an immediate refresh when the user returns to the tab.
 */
export function useVisibilityPolling(
  callback: () => void | Promise<void>,
  intervalMs = 25000,
  enabled = true
): void {
  const savedCallback = useRef(callback);

  useEffect(() => {
    savedCallback.current = callback;
  }, [callback]);

  useEffect(() => {
    if (!enabled || typeof window === "undefined") {
      return;
    }

    const runIfVisible = () => {
      if (!document.hidden) {
        void savedCallback.current();
      }
    };

    const timer = window.setInterval(runIfVisible, intervalMs);
    const onVisibilityChange = () => {
      if (!document.hidden) {
        void savedCallback.current();
      }
    };

    document.addEventListener("visibilitychange", onVisibilityChange);

    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [intervalMs, enabled]);
}
