import { fireEvent, render, screen } from "@testing-library/react";
import { vi } from "vitest";
import { MockServer, type MockOptions } from "../../mock/server.ts";
import { App } from "../App";

export { DEV_KEY_FILE } from "../../mock/vault.ts";
export { SAMPLE_MASTER } from "../../mock/server.ts";

export interface Call {
  method: string;
  url: string;
  /** Copy of the request body as sent (the client zeroes secret frames afterwards). */
  body: Uint8Array;
}

/**
 * Stubs `fetch` with the in-memory mock of docs/API.md (no latency) and records every
 * request. The real API client, frames included, runs unchanged.
 */
export function installMock(options: MockOptions = {}) {
  const server = new MockServer({ token: "test-token", delay: async () => undefined, ...options });
  const calls: Call[] = [];
  /** Overrides for single requests: return a Response to answer instead of the mock. */
  const overrides: ((method: string, url: string) => Response | null)[] = [];
  const fetchStub = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = String(input);
    const method = init.method ?? "GET";
    const raw = init.body;
    const body = ArrayBuffer.isView(raw) ? Uint8Array.from(new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength)) : typeof raw === "string" ? new TextEncoder().encode(raw) : new Uint8Array(0);
    calls.push({ method, url, body: Uint8Array.from(body) });
    for (const o of overrides) {
      const r = o(method, url);
      if (r !== null) return r;
    }
    if (server.quit) throw new TypeError("Failed to fetch");
    const headers = new Headers(init.headers);
    const res = await server.handle({
      method,
      url,
      headers: { authorization: headers.get("Authorization") ?? undefined, "content-type": headers.get("Content-Type") ?? undefined },
      body: Buffer.from(body),
    });
    return new Response(res.status === 204 ? null : res.body, { status: res.status, headers: res.headers });
  });
  vi.stubGlobal("fetch", fetchStub);
  return {
    server,
    calls,
    overrides,
    /** Requests with this method and path (query ignored). */
    callsTo: (method: string, path: string) => calls.filter((c) => c.method === method && c.url.split("?")[0] === path),
  };
}

/** Opens the app like the launcher does: #token=… in the URL. */
export function renderApp(token = "test-token") {
  window.history.replaceState(null, "", `/#token=${token}`);
  return render(<App />);
}

/** Waits until the vault list is shown. */
export async function waitForVault() {
  return screen.findByRole("heading", { name: /Passwords/ }, { timeout: 3000 });
}

export const text = (b: Uint8Array): string => new TextDecoder().decode(b);

/** Text of the inline form error (the toast region is an alert region too). */
export function formError(): string | null {
  return document.querySelector(".form-error")?.textContent ?? null;
}

/** Text of all toasts shown right now. */
export function toasts(): string[] {
  return [...document.querySelectorAll(".toast")].map((t) => t.textContent ?? "");
}

/** Presses Escape on the open dialog (the native <dialog> fires "cancel"). */
export function escape(dialog: HTMLElement): void {
  fireEvent(dialog, new Event("cancel", { cancelable: true }));
}
