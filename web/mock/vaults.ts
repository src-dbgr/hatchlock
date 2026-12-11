import { HttpError, MockVault } from "./vault.ts";

const NAME = /^[a-z0-9][a-z0-9_-]{0,39}$/;

/**
 * Several vaults in one "directory"; exactly one is open. A vault name "busy" simulates
 * VAULT_IN_USE, a vault name "unfinished" an unfinished transaction (rename/delete: 409).
 */
export class VaultDirectory {
  readonly directory = "/home/dev/.hatchlock";
  private vaults = new Map<string, MockVault>();
  currentName = "vault";
  /** GET /api/state "version"; null like a development build. */
  version: string | null = null;
  /** GET /api/vaults "conflictCopies": other .db files of the folder (file names). */
  conflictCopies: string[] = [];

  constructor(
    private readonly idleLockSeconds: number,
    private readonly minMasterLength: number,
  ) {
    this.vaults.set("vault", this.make());
  }

  make(): MockVault {
    return new MockVault(this.idleLockSeconds, this.minMasterLength);
  }

  add(name: string, vault: MockVault): void {
    this.vaults.set(name, vault);
  }

  get current(): MockVault {
    return this.vaults.get(this.currentName)!;
  }

  private exists(name: string): boolean {
    const v = this.vaults.get(name);
    return v !== undefined && v.state !== "UNINITIALIZED";
  }

  info() {
    return { ...this.current.info(), vault: { name: this.currentName }, version: this.version };
  }

  list() {
    const names = [...this.vaults.keys()].filter((n) => this.exists(n) || n === this.currentName).sort();
    return {
      current: this.currentName,
      vaults: names.map((name) => ({ name })),
      directory: this.directory,
      conflictCopies: this.conflictCopies.map((file) => ({ file, vault: conflictCopyOf(file, names) })),
    };
  }

  private validName(value: unknown, key = "name"): string {
    const name = typeof value === "object" && value !== null ? (value as Record<string, unknown>)[key] : undefined;
    if (typeof name !== "string" || !NAME.test(name)) throw new HttpError(400, "invalid vault name");
    return name;
  }

  /** An existing vault that is not held by another instance ("busy" always is). */
  private usable(name: string): MockVault {
    if (!this.exists(name)) throw new HttpError(404, `vault ${name} does not exist`, "NO_SUCH_VAULT");
    if (name === "busy") throw new HttpError(409, `vault ${name} is in use by another instance`, "VAULT_IN_USE");
    return this.vaults.get(name)!;
  }

  /** Rename and delete refuse a vault whose last change did not finish (the server rolls it back on open). */
  private settled(name: string): void {
    if (name === "unfinished") {
      throw new HttpError(
        409,
        `The vault "${name}" has an unfinished transaction (it was interrupted, e.g. by a crash). Open and unlock it once so that it is completed, then try again.`,
        "UNFINISHED_TRANSACTION",
        { name },
      );
    }
  }

  /** Renaming the current vault locks it; it stays current under the new name. */
  rename(body: unknown): void {
    const from = this.validName(body, "from");
    const to = this.validName(body, "to");
    const vault = this.usable(from);
    this.settled(from);
    if (from === to) return;
    if (this.vaults.has(to)) throw new HttpError(409, `vault ${to} already exists`, "VAULT_EXISTS");
    this.vaults.delete(from);
    this.vaults.set(to, vault);
    if (from === this.currentName) {
      vault.lock();
      this.currentName = to;
    }
  }

  /** Moves a vault (not the current one) into .trash; returns the new path. */
  delete(body: unknown): string {
    const name = this.validName(body);
    if (name === this.currentName) throw new HttpError(409, `vault ${name} is open – switch to another vault first`, "CURRENT_VAULT");
    this.usable(name);
    this.settled(name);
    this.vaults.delete(name);
    return `${this.directory}/.trash/${name}-${stamp()}.db`;
  }

  /** A consistent copy in backups/ (any vault, any state); returns its path. */
  backup(body: unknown): string {
    const name = this.validName(body);
    // SQLite's online backup works while another instance has the vault open: no VAULT_IN_USE.
    if (!this.exists(name)) throw new HttpError(404, `vault ${name} does not exist`, "NO_SUCH_VAULT");
    return `${this.directory}/backups/${name}-${stamp()}.db`;
  }

  /** Locks the current vault; an uncreated one disappears (nothing was written). */
  private leaveCurrent(): void {
    const cur = this.current;
    cur.lock();
    if (cur.state === "UNINITIALIZED") this.vaults.delete(this.currentName);
  }

  open(body: unknown): void {
    const name = this.validName(body);
    if (name === this.currentName) return;
    if (!this.exists(name)) throw new HttpError(404, `vault ${name} does not exist`, "NO_SUCH_VAULT");
    if (name === "busy") throw new HttpError(409, `vault ${name} is in use by another instance`, "VAULT_IN_USE");
    this.leaveCurrent();
    this.currentName = name;
  }

  create(body: unknown): void {
    const name = this.validName(body);
    if (this.exists(name)) throw new HttpError(409, `vault ${name} already exists`, "VAULT_EXISTS");
    if (name === this.currentName) return; // already the new, uncreated current vault
    this.leaveCurrent();
    this.vaults.set(name, this.make());
    this.currentName = name;
  }
}

/**
 * The vault a conflict copy's name starts with (the longest match), like the server
 * (VaultDirectory.copyOf): followed by a character no vault name has, or by "-" and a rest with
 * an upper-case letter (OneDrive's "-<COMPUTER>").
 */
function conflictCopyOf(file: string, names: string[]): string | null {
  const stem = file.endsWith(".db") ? file.slice(0, -3) : file;
  const matches = names.filter((n) => {
    if (!stem.startsWith(n) || stem.length === n.length) return false;
    const next = stem[n.length]!;
    const rest = stem.slice(n.length);
    return !/[a-z0-9_-]/.test(next) || (next === "-" && rest !== rest.toLowerCase());
  });
  return matches.sort((a, b) => b.length - a.length)[0] ?? null;
}

/** 20261201T101500Z */
function stamp(): string {
  return new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
}
