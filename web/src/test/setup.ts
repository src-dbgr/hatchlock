import { afterEach, vi } from "vitest";
import { setLanguage } from "../i18n";
import { breachFileChanged } from "../lib/breachFile";

// Shared by all tests; the DOM part only applies to component tests (jsdom).
if (typeof window !== "undefined") {
  const { cleanup } = await import("@testing-library/react");

  // jsdom has no modal dialogs: a minimal showModal/close that toggles `open`.
  const proto = HTMLDialogElement.prototype as HTMLDialogElement & { showModal?: () => void };
  if (typeof proto.showModal !== "function") {
    proto.showModal = function showModal(this: HTMLDialogElement) {
      this.setAttribute("open", "");
    };
  }
  if (typeof proto.close !== "function") {
    proto.close = function close(this: HTMLDialogElement) {
      this.removeAttribute("open");
    };
  }
  // Key file downloads use object URLs.
  if (typeof URL.createObjectURL !== "function") URL.createObjectURL = () => "blob:test";
  if (typeof URL.revokeObjectURL !== "function") URL.revokeObjectURL = () => undefined;
  HTMLAnchorElement.prototype.click = function click() {};

  afterEach(() => {
    cleanup();
    window.sessionStorage.clear();
    window.history.replaceState(null, "", "/");
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
  breachFileChanged(null); // kept in memory per tab, so per test
  setLanguage(null); // back to the browser language (English in the tests)
  vi.restoreAllMocks();
});
