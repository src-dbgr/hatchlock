import { HttpError } from "./vault.ts";

/** The browser bridge of the mock (docs/API.md "Browsers"): what the UI sees of pairings and browser requests. */

export interface MockPending {
  browser: string;
  label: string;
  caller: string;
  code: string;
  expires: string;
}

export interface MockNotice {
  id: string;
  time: string;
  browser: string;
  label: string;
  entry: string;
  host: string;
  what: string;
}

export interface MockConfirmation {
  id: string;
  kind: "secret" | "lookups" | "reprompt" | "write" | "writeScope" | "identityScope";
  browser: string;
  label: string;
  entry: string | null;
  host: string | null;
  what: string | null;
  daily: boolean;
  action?: "create" | "update" | null;
  reason?: "unlock" | "daily" | "entryDaily" | "historyFull" | "card" | null;
  pairingId: string;
}

export interface MockPick {
  id: string;
  browser: string;
  label: string;
  origin: string;
  host: string;
  secure: boolean;
  lookalike: string | null;
  expires: string;
}

export interface MockPairing {
  id: string;
  label: string;
  browser: string;
  caller: string;
  created: string;
  lastUsed: string;
  /** "May save logins" (off by default). */
  write: boolean;
  identities: boolean;
}

/** "Allow once" works only this long after the request was first shown (GET /api/state). */
export const MOCK_ALLOW_DELAY_MS = 1000;

const CHROME = "chromium:abcdefghijklmnopabcdefghijklmnop";
const FIREFOX = "gecko:hatchlock@example.org";

/** A status text of the browser connection as the server sends it: its code, values and English text. */
export interface MockCoded {
  reason: string;
  data: Record<string, unknown>;
  message: string;
}

const coded = (reason: string, message: string, data: Record<string, unknown> = {}): MockCoded => ({ reason, data, message });

let counter = 0;
const nextId = (length: number): string => (++counter).toString(16).padStart(length, "0");

export class MockBridge {
  available = true;
  /** Why the connection does not run (`unavailable` and `unavailableDetail`), or null. */
  unavailable: MockCoded | null = null;
  sessions = 0;
  pending: MockPending | null = null;
  /** The open picker ("Search in Hatchlock"), and what was chosen in it last. */
  pick: MockPick | null = null;
  /** A browser's "Open in Hatchlock" at a login's password check (health.show), until a tab showed it. */
  healthFocus: { id: string; entry: string; expires: string } | null = null;
  chosen: { origin: string; entry: string; addWebsite: boolean } | null = null;
  pairings: MockPairing[] = [];
  notices: MockNotice[] = [];
  activity: MockNotice[] = [];
  confirmations: MockConfirmation[] = [];
  private readonly shownAt = new Map<string, number>();
  /** The registration of the browser connection: the installation (null: not a package) and the browsers found. */
  installation: string | null = "/Applications/Hatchlock.app";
  hostRefusal: MockCoded | null = null;
  /** What the check at start removed, one notice per browser (`notice` and `noticeDetails`). */
  hostNotices: MockCoded[] = [];
  readonly hosts = new Map<string, { found: boolean; setUp: boolean }>([
    ["Chrome", { found: true, setUp: false }],
    ["Edge", { found: false, setUp: false }],
    ["Brave", { found: false, setUp: false }],
    ["Chromium", { found: false, setUp: false }],
    ["Firefox", { found: true, setUp: false }],
  ]);

  constructor(private readonly now: () => number) {}

  /** A bridge with something in every part, for the dev server (MOCK_BRIDGE=demo) and tests. */
  demo(): this {
    const today = new Date(this.now()).toISOString().slice(0, 10);
    this.pairings.push({ id: nextId(32), label: "Work profile", browser: "Chrome", caller: CHROME, created: "2026-11-02", lastUsed: today, write: true, identities: true });
    this.pairings.push({ id: nextId(32), label: "Firefox at home", browser: "Firefox", caller: FIREFOX, created: "2026-10-20", lastUsed: "2026-12-01", write: false, identities: false });
    this.sessions = 1;
    this.release(this.pairings[0]!, "GitHub", "github.com", "password");
    this.confirm("secret", this.pairings[0]!, "Bank", "bank.example", "password", false);
    return this;
  }

  /** A browser asks to pair (pair.begin). */
  begin(browser = "Chrome", label = "Work profile", caller = CHROME): MockPending {
    this.pending = { browser, label, caller, code: "482913", expires: new Date(this.now() + 120_000).toISOString() };
    return this.pending;
  }

  /** A browser asks to choose a login for its page (pick). */
  askPick(origin: string, pairing: MockPairing | null = null, lookalike: string | null = null): MockPick {
    const url = new URL(origin);
    this.pick = { id: nextId(16), browser: pairing?.browser ?? "Chrome", label: pairing?.label ?? "Work profile",
      origin, host: url.hostname, secure: url.protocol === "https:", lookalike,
      expires: new Date(this.now() + 120_000).toISOString() };
    return this.pick;
  }

  /** A browser asks to see the password check of one login (health.show). */
  askHealth(entry: string): { id: string; entry: string; expires: string } {
    this.healthFocus = { id: nextId(16), entry, expires: new Date(this.now() + 60_000).toISOString() };
    return this.healthFocus;
  }

  healthShown(id: string): void {
    if (this.healthFocus === null || this.healthFocus.id !== id) throw new HttpError(404, "Not found");
    this.healthFocus = null;
  }

  /** The user chose a login in the picker; the caller adds the website. */
  choosePick(id: string, entry: string, addWebsite: boolean): MockPick {
    const pick = this.pick;
    if (pick === null || pick.id !== id) throw new HttpError(404, "Not found");
    const shown = this.shownAt.get(id);
    if (shown === undefined || this.now() - shown < MOCK_ALLOW_DELAY_MS) {
      throw new HttpError(409, "Look at the request for a second before you allow it.", "TOO_EARLY");
    }
    this.pick = null;
    this.chosen = { origin: pick.origin, entry, addWebsite };
    return pick;
  }

  cancelPick(id: string): void {
    if (this.pick === null || this.pick.id !== id) throw new HttpError(404, "Not found");
    this.pick = null;
  }

  /** A secret released to a browser. */
  release(pairing: MockPairing, entry: string, host: string, what: string): MockNotice {
    const notice = { id: nextId(16), time: new Date(this.now()).toISOString(), browser: pairing.browser, label: pairing.label, entry, host, what };
    this.notices.push(notice);
    this.activity.unshift(notice);
    return notice;
  }

  /** A request that waits for the user. */
  confirm(kind: MockConfirmation["kind"], pairing: MockPairing, entry: string | null, host: string | null, what: string | null, daily: boolean): MockConfirmation {
    const confirmation = { id: nextId(16), kind, browser: pairing.browser, label: pairing.label, entry, host, what, daily, pairingId: pairing.id };
    this.confirmations.push(confirmation);
    return confirmation;
  }

  info(unlocked: boolean, browserAccess: boolean | null) {
    if (this.pending !== null && Date.parse(this.pending.expires) <= this.now()) this.pending = null;
    if (this.pick !== null && Date.parse(this.pick.expires) <= this.now()) this.pick = null;
    if (this.healthFocus !== null && Date.parse(this.healthFocus.expires) <= this.now()) this.healthFocus = null;
    if (!unlocked) this.lock();
    if (unlocked) {
      for (const c of this.confirmations) if (!this.shownAt.has(c.id)) this.shownAt.set(c.id, this.now());
      if (this.pick !== null && !this.shownAt.has(this.pick.id)) this.shownAt.set(this.pick.id, this.now());
    }
    return {
      available: this.available,
      unavailable: this.unavailable?.message ?? null,
      sessions: unlocked ? this.sessions : 0,
      pairing: unlocked ? this.pending : null,
      notices: unlocked ? this.notices.map((n) => ({ ...n })) : [],
      confirmations: unlocked ? this.confirmations.map(({ pairingId: _, ...c }) => c) : [],
      browserAccess: unlocked ? browserAccess : null,
      pick: unlocked ? this.pick : null,
      healthFocus: unlocked ? this.healthFocus : null,
    };
  }

  list(browserAccess: boolean) {
    return {
      available: this.available,
      unavailable: this.unavailable?.message ?? null,
      unavailableDetail: this.unavailable,
      pairings: this.pairings.map((p) => ({ ...p })),
      browserAccess,
      activity: this.activity.map(({ id: _, ...a }) => a),
    };
  }

  /** GET /api/browsers/hosts and the answers of setup and remove. */
  hostsReport(changes: MockCoded[] = []) {
    const refusal =
      this.installation === null
        ? coded("HOSTS_NOT_INSTALLED", "Browsers can be set up only from an installed Hatchlock.")
        : this.hostRefusal;
    return {
      installation: this.installation,
      refusal: refusal?.message ?? null,
      refusalDetail: refusal,
      placeholderIds: false,
      browsers: [...this.hosts].map(([browser, h]) => ({
        browser,
        found: h.found,
        state: h.setUp ? "SET_UP" : h.found ? "NOT_SET_UP" : "NOT_FOUND",
        manifest: this.manifest(browser),
        relay: h.setUp ? `${this.installation}/Contents/MacOS/hatchlock-bridge` : null,
      })),
      changes: changes.map((c) => c.message),
      changeDetails: changes,
      notice:
        this.hostNotices.length === 0
          ? null
          : `Hatchlock removed its browser registration: ${this.hostNotices.map((n) => n.message).join("; ")}. Set up browsers again; if others could change a path, move Hatchlock to a private location first.`,
      noticeDetails: this.hostNotices,
    };
  }

  private manifest(browser: string): string {
    return `/home/me/.config/${browser.toLowerCase()}/NativeMessagingHosts/app.hatchlock.bridge.json`;
  }

  setUpHosts() {
    if (this.installation === null || this.hostRefusal !== null) return this.hostsReport();
    const changes: MockCoded[] = [];
    for (const [browser, h] of this.hosts) {
      if (!h.found) continue;
      h.setUp = true;
      const manifest = this.manifest(browser);
      changes.push(coded("HOST_SET_UP", `${browser}: set up (${manifest})`, { browser, manifest }));
    }
    return this.hostsReport(changes);
  }

  removeHosts() {
    const changes: MockCoded[] = [];
    for (const [browser, h] of this.hosts) {
      if (!h.setUp) continue;
      h.setUp = false;
      changes.push(coded("HOST_REMOVED", `${browser}: removed`, { browser }));
    }
    return this.hostsReport(changes.length === 0 ? [coded("HOSTS_NOTHING_REGISTERED", "Nothing was registered.")] : changes);
  }

  remove(id: string): void {
    const before = this.pairings.length;
    this.pairings = this.pairings.filter((p) => p.id !== id);
    if (this.pairings.length === before) throw new HttpError(404, "Not found");
    this.confirmations = this.confirmations.filter((c) => c.pairingId !== id);
  }

  removeAll(): number {
    const removed = this.pairings.length;
    this.pairings = [];
    this.confirmations = [];
    return removed;
  }

  seen(ids: string[] | null): void {
    this.notices = ids === null ? [] : this.notices.filter((n) => !ids.includes(n.id));
  }

  private find(id: string): MockConfirmation {
    const confirmation = this.confirmations.find((c) => c.id === id);
    if (!confirmation) throw new HttpError(404, "Not found");
    return confirmation;
  }

  private drop(id: string): void {
    this.confirmations = this.confirmations.filter((c) => c.id !== id);
  }

  allow(id: string): void {
    const confirmation = this.find(id);
    if (confirmation.kind === "reprompt") throw new HttpError(404, "Not found");
    const shown = this.shownAt.get(id);
    if (shown === undefined || this.now() - shown < MOCK_ALLOW_DELAY_MS) {
      throw new HttpError(409, "Look at the request for a second before you allow it.", "TOO_EARLY");
    }
    if (confirmation.kind === "writeScope") this.setWrite(confirmation.pairingId, true);
    if (confirmation.kind === "identityScope") this.setIdentities(confirmation.pairingId, true);
    this.drop(id);
  }

  /** "May save logins" of a pairing (PUT /api/browsers/pairings/{id}/write). */
  setWrite(id: string, write: boolean): void {
    const pairing = this.pairings.find((p) => p.id === id);
    if (!pairing) throw new HttpError(404, "Not found");
    pairing.write = write;
    this.confirmations = this.confirmations.filter((c) => c.pairingId !== id || c.kind !== "writeScope");
  }

  /** "May fill identities" of a pairing (PUT /api/browsers/pairings/{id}/identities). */
  setIdentities(id: string, identities: boolean): void {
    const pairing = this.pairings.find((p) => p.id === id);
    if (!pairing) throw new HttpError(404, "Not found");
    pairing.identities = identities;
    this.confirmations = this.confirmations.filter((c) => c.pairingId !== id || c.kind !== "identityScope");
  }

  refuse(id: string): void {
    this.find(id);
    this.drop(id);
  }

  removePairingOf(id: string): void {
    this.remove(this.find(id).pairingId);
  }

  grant(id: string): void {
    if (this.find(id).kind !== "reprompt") throw new HttpError(404, "Not found");
    this.drop(id);
  }

  /** Every lock ends the requests of the unlock; notices stay until seen. */
  lock(): void {
    this.confirmations = [];
    this.pending = null;
    this.pick = null;
    this.healthFocus = null;
    this.sessions = 0;
  }
}
