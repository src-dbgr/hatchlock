import { HttpError, MockVault } from "./vault.ts";

const NAME = /^[a-z0-9][a-z0-9_-]{0,39}$/;

/** Several vaults in one "directory"; exactly one is open. A vault name "busy" simulates VAULT_IN_USE. */
export class VaultDirectory {
  readonly directory = "/home/dev/.seed-perm-pw-mgr";
  private vaults = new Map<string, MockVault>();
  currentName = "vault";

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
    return { ...this.current.info(), vault: { name: this.currentName } };
  }

  list() {
    const names = [...this.vaults.keys()].filter((n) => this.exists(n) || n === this.currentName).sort();
    return { current: this.currentName, vaults: names.map((name) => ({ name })), directory: this.directory };
  }

  private validName(value: unknown): string {
    const name = typeof value === "object" && value !== null ? (value as { name?: unknown }).name : undefined;
    if (typeof name !== "string" || !NAME.test(name)) throw new HttpError(400, "invalid vault name");
    return name;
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
