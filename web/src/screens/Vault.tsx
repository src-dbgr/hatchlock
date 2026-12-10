import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, ApiError, isReadOnlyRefusal } from "../api/client";
import type { Entry } from "../api/types";
import { AppVersion } from "../components/AppVersion";
import { Brand, useOpenFavicon } from "../components/Brand";
import { ConfirmDialog } from "../components/Dialog";
import { CsvImportDialog } from "../components/CsvImportDialog";
import { AddEntryDialog, ChangePasswordDialog, EditEntryDialog, ImportDialog, RotateDialog } from "../components/EntryDialogs";
import { EntryCard, type EntryAction } from "../components/EntryCard";
import { ExportDialog } from "../components/ExportDialog";
import { FieldsDialog } from "../components/FieldsDialog";
import { EditContentDialog } from "../components/KindEntryForms";
import { withDetails } from "../lib/entryModel";
import { RenameTagDialog } from "../components/RenameTagDialog";
import { HealthDialog } from "../components/HealthDialog";
import type { TagRename } from "../api/types";
import { ClockIcon, EditIcon, GlobeIcon, ImportIcon, KeyIcon, LockIcon, PlusIcon, PowerIcon, SearchIcon, ShieldIcon, StarIcon, TagIcon, TrashIcon } from "../components/Icons";
import { TrashView } from "../components/TrashView";
import { RepromptProvider } from "../components/Reprompt";
import { MenuButton } from "../components/MenuButton";
import { READ_ONLY_HINT, ReadOnlyBanner, useReadOnlyControl, writeTitle } from "../components/ReadOnly";
import { SecurityDialog } from "../components/SecurityDialog";
import { BrowserRequests } from "../components/BrowserRequests";
import { BrowsersDialog } from "../components/BrowsersDialog";
import { VaultSwitcher } from "../components/VaultSwitcher";
import { useApp } from "../context";
import { formatDuration } from "../lib/format";
import { compareEntries, filterEntries } from "../lib/search";
import { allTags, compareExpiry, compareFavoritesFirst, contentOf, detailsOf, expiryState, hasTag, isFavorite } from "../lib/entryModel";
import { useIdleTimeout } from "../lib/useIdleTimeout";
import { useKeepAlive } from "../lib/useKeepAlive";

type DialogState =
  | { kind: "add" }
  | { kind: "import" }
  | { kind: "csv" }
  | { kind: "export" }
  | { kind: "quit" }
  | { kind: "security" }
  | { kind: "browsers" }
  | { kind: "renameTag"; tag: string; count: number }
  | { kind: "health" }
  | { kind: EntryAction; entry: Entry }
  | null;

export function Vault() {
  const { info, notify, handleError, lock, quit, refreshInfo } = useApp();
  // A read-only vault: reading, copying and export stay; every writing action is disabled up front.
  const readOnly = info.readOnly !== null;
  const readOnlyTitle = writeTitle(info);
  const ro = useReadOnlyControl();
  const menuReason = ro.id !== undefined ? { describedBy: ro.id } : {};
  useOpenFavicon();
  const [entries, setEntries] = useState<Entry[] | null>(null);
  const [query, setQuery] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [dialog, setDialog] = useState<DialogState>(null);
  const searchRef = useRef<HTMLInputElement>(null);

  const [loadCount, setLoadCount] = useState(0);
  const reloadEntries = () => setLoadCount((n) => n + 1);

  useEffect(() => {
    let cancelled = false;
    api.listEntries().then(
      (list) => {
        if (!cancelled) setEntries(list);
      },
      (err: unknown) => {
        if (!cancelled) handleError(err);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [handleError, loadCount]);

  useIdleTimeout(
    info.idleLockSeconds,
    useCallback(() => void lock("idle"), [lock]),
  );

  // Keep-alive: while the user is active in this tab, tell the server (at most once a
  // minute), so its idle lock fires only when the user is really idle.
  useKeepAlive(
    useCallback(() => {
      api.ping().catch((err: unknown) => handleError(err));
    }, [handleError]),
  );

  // Pending "scroll to the saved entry" timer; cleared on unmount.
  const scrollTimer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(scrollTimer.current), []);

  // "/" focuses the search field (unless typing somewhere already).
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target instanceof Element ? e.target : null;
      const typing = target?.closest("input, textarea, select, [contenteditable], dialog") != null;
      if (e.key === "/" && !typing && !e.metaKey && !e.ctrlKey && !e.altKey) {
        e.preventDefault();
        searchRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // A tag filter is what a folder is elsewhere (concept, non-goals). It is kept while the vault is
  // open, in memory only: tag names never go into the browser's storage.
  const [filter, setFilter] = useState<Filter>({ kind: "all" });
  const tags = useMemo(() => allTags(entries ?? []), [entries]);
  const favoriteCount = useMemo(() => (entries ?? []).filter(isFavorite).length, [entries]);
  const expiringCount = useMemo(() => (entries ?? []).filter(isExpiring).length, [entries]);
  const activeFilter: Filter =
    (filter.kind === "tag" && !tags.some((t) => t.tag.toLowerCase() === filter.tag.toLowerCase())) || (filter.kind === "favorites" && favoriteCount === 0) || (filter.kind === "expiring" && expiringCount === 0)
      ? { kind: "all" }
      : filter;
  const filterKey = activeFilter.kind === "tag" ? `tag:${activeFilter.tag}` : activeFilter.kind;
  const visible = useMemo(() => {
    const base = (entries ?? []).filter((e) => matchesFilter(e, activeFilter));
    const found = filterEntries(base, query);
    // expiring: the earliest first; otherwise favourites first
    return activeFilter.kind === "expiring" ? found.sort((a, b) => compareExpiry(a.details?.expires ?? null, b.details?.expires ?? null)) : found.sort(compareFavoritesFirst);
    // activeFilter is the same while filterKey is
  }, [entries, query, filterKey]);

  const toggleFavorite = async (entry: Entry) => {
    if (entry.details === null) return;
    const d = detailsOf(entry);
    if (d === null) return;
    try {
      upsert(withDetails(entry, await api.editContent(entry.id, { ...contentOf(d), favorite: !d.favorite })));
    } catch (err) {
      handleError(err);
      if (isReadOnlyRefusal(err)) void refreshInfo();
    }
  };

  /** From the password report: the entry, opened and in view (the search and the filter cleared). */
  const showEntry = (id: string) => {
    setDialog(null);
    setQuery("");
    setFilter({ kind: "all" });
    setExpandedId(id);
    if (!(entries ?? []).some((e) => e.id === id)) reloadEntries(); // added elsewhere (the command line) meanwhile
    window.clearTimeout(scrollTimer.current);
    scrollTimer.current = window.setTimeout(() => document.getElementById(`entry-${id}`)?.scrollIntoView?.({ block: "nearest", behavior: "smooth" }), 50);
  };

  /** Many entries changed at once: the list is loaded again, and the filter follows the new name. */
  const tagRenamed = (result: TagRename) => {
    setDialog(null);
    setFilter({ kind: "tag", tag: result.tag });
    reloadEntries();
    const entries = result.changed === 1 ? "1 entry" : `${result.changed} entries`;
    notify(`Tag renamed to ${result.tag} on ${entries}.`, "success");
    if (result.skipped.length > 0) {
      const one = result.skipped.length === 1;
      notify(`${result.skipped.join(", ")} ${one ? "keeps" : "keep"} the old name: ${one ? "it" : "they"} cannot be changed here.`, "info");
    }
  };

  const upsert = (entry: Entry) => {
    setEntries((list) => [...(list ?? []).filter((e) => e.id !== entry.id), entry].sort(compareEntries));
  };

  const closeDialog = () => setDialog(null);

  const saved = (message: string) => (entry: Entry) => {
    upsert(entry);
    setExpandedId(entry.id);
    setDialog(null);
    notify(message, "success");
    window.clearTimeout(scrollTimer.current);
    scrollTimer.current = window.setTimeout(
      () => document.getElementById(`entry-${entry.id}`)?.scrollIntoView?.({ block: "nearest", behavior: "smooth" }),
      50,
    );
  };

  const remove = async (entry: Entry) => {
    try {
      await api.deleteEntry(entry.id);
      setEntries((list) => (list ?? []).filter((e) => e.id !== entry.id));
      setDialog(null);
      notify(`${entry.site} deleted.`, "success");
    } catch (err) {
      setDialog(null);
      handleError(err);
      if (isReadOnlyRefusal(err)) void refreshInfo();
    }
  };

  // Format 7: Delete moves the entry to the trash at once, with Undo in the toast.
  const headingRef = useRef<HTMLHeadingElement>(null);
  /** The toast's Undo (its button disappears): the focus goes to the restored entry, else the heading. */
  const [focusEntry, setFocusEntry] = useState<string | null>(null);
  useEffect(() => {
    if (focusEntry === null || entries === null) return;
    const target = document.getElementById(`entry-${focusEntry}`)?.querySelector<HTMLElement>(".entry-main");
    if (target) target.focus();
    else if (visible.some((e) => e.id === focusEntry)) return; // shown with the next render
    else headingRef.current?.focus(); // filtered out or gone
    setFocusEntry(null);
  }, [focusEntry, entries, visible]);
  const restore = async (entry: Entry) => {
    const focusRestored = () => setFocusEntry(entry.id);
    try {
      upsert(await api.restoreEntry(entry.id));
      notify(`${entry.site} restored.`, "success");
      focusRestored();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409 && !isReadOnlyRefusal(err)) {
        // not in the trash (any more): restored meanwhile, e.g. in the Trash view or another tab
        notify(`${entry.site} is not in the trash.`, "info");
        reloadEntries();
        focusRestored();
        return;
      }
      handleError(err);
      if (isReadOnlyRefusal(err)) void refreshInfo();
    }
  };
  const moveToTrash = async (entry: Entry) => {
    try {
      await api.trashEntry(entry.id);
      setEntries((list) => (list ?? []).filter((e) => e.id !== entry.id));
      headingRef.current?.focus(); // its card, which had the focus, is gone
      notify(`${entry.site} moved to the trash.`, "success", { label: "Undo", onSelect: () => void restore(entry) });
    } catch (err) {
      handleError(err);
      if (isReadOnlyRefusal(err)) void refreshInfo();
    }
  };
  const onAction = (kind: EntryAction, entry: Entry) => {
    if (kind === "delete" && entry.details !== null) void moveToTrash(entry);
    else setDialog({ kind, entry });
  };

  const [showTrash, setShowTrash] = useState(false);
  const trashButtonRef = useRef<HTMLButtonElement>(null);
  const closeTrash = () => {
    setShowTrash(false);
    window.setTimeout(() => trashButtonRef.current?.focus(), 0);
  };

  const total = entries?.length ?? 0;

  return (
    <RepromptProvider>
      <div className="vault-page">
        <header className="topbar">
          <div className="topbar-inner">
            <Brand open />
            <div className="topbar-actions">
              <VaultSwitcher unlocked />
              <button type="button" className="button button-ghost" onClick={() => setDialog({ kind: "security" })}>
                <ShieldIcon /> <span>Security</span>
              </button>
              <button type="button" className="button button-ghost" onClick={() => setDialog({ kind: "browsers" })}>
                <GlobeIcon /> <span>Browsers</span>
              </button>
              <button type="button" className="button button-ghost" onClick={() => void lock("manual")}>
                <LockIcon /> <span>Lock</span>
              </button>
              <button type="button" className="button button-ghost" onClick={() => setDialog({ kind: "quit" })}>
                <PowerIcon /> <span>Quit</span>
              </button>
            </div>
          </div>
        </header>

        <main className="vault" aria-busy={entries === null}>
          <ReadOnlyBanner readOnly={info.readOnly} />
          <BrowserRequests />
          {showTrash ? (
            <TrashView onBack={closeTrash} onRestored={upsert} />
          ) : (
            <>
              <div className="vault-head">
                <h1 ref={headingRef} tabIndex={-1}>
                  Passwords {entries !== null ? <span className="count">{total}</span> : null}
                </h1>
                <div className="vault-head-actions">
                  {ro.reason}
                  {info.format >= 7 ? (
                    <button ref={trashButtonRef} type="button" className="button button-ghost trash-button" title="Trash" onClick={() => setShowTrash(true)}>
                      <TrashIcon /> <span className="trash-label">Trash</span>
                    </button>
                  ) : null}
                  {total > 0 ? (
                    <button type="button" className="button button-ghost" onClick={() => setDialog({ kind: "health" })}>
                      <ShieldIcon /> <span>Check passwords</span>
                    </button>
                  ) : null}
                  <MenuButton
                    name="Import and export"
                    label={
                      <>
                        <ImportIcon /> Import / Export
                      </>
                    }
                    items={[
                      { label: "Import from a file…", onSelect: () => setDialog({ kind: "csv" }), disabled: readOnly, ...(readOnlyTitle ? { title: readOnlyTitle } : {}), ...menuReason },
                      { label: "Import token…", onSelect: () => setDialog({ kind: "import" }), disabled: readOnly, ...(readOnlyTitle ? { title: readOnlyTitle } : {}), ...menuReason },
                      { label: "Export…", onSelect: () => setDialog({ kind: "export" }) },
                    ]}
                  />
                  <button type="button" className="button button-primary" onClick={() => setDialog({ kind: "add" })} disabled={readOnly} title={readOnlyTitle} {...ro.a11y}>
                    <PlusIcon /> New entry
                  </button>
                </div>
              </div>

              {total > 0 ? (
                <div className="search">
                  <SearchIcon className="search-icon" />
                  <label htmlFor="search" className="sr-only">
                    Search entries
                  </label>
                  <input
                    ref={searchRef}
                    id="search"
                    className="input search-input"
                    type="search"
                    placeholder="Search entries"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Escape") setQuery("");
                    }}
                    autoComplete="off"
                    spellCheck={false}
                  />
                  <kbd className="search-kbd" aria-hidden="true">
                    /
                  </kbd>
                </div>
              ) : null}
              {total > 0 ? (
                <FilterBar
                  filter={activeFilter}
                  total={total}
                  favorites={favoriteCount}
                  expiring={expiringCount}
                  tags={tags}
                  onChange={setFilter}
                  rename={
                    activeFilter.kind === "tag" ? (
                      <button
                        type="button"
                        className="button button-ghost button-sm"
                        onClick={() => setDialog({ kind: "renameTag", tag: activeFilter.tag, count: tags.find((t) => t.tag.toLowerCase() === activeFilter.tag.toLowerCase())?.count ?? 0 })}
                        disabled={readOnly}
                        title={readOnly ? readOnlyTitle : undefined}
                        {...ro.a11y}
                      >
                        <EditIcon /> Rename tag
                      </button>
                    ) : null
                  }
                />
              ) : null}

              {entries === null ? (
                <ul className="entries" aria-label="Loading entries">
                  {[0, 1, 2].map((i) => (
                    <li key={i} className="entry skeleton" aria-hidden="true" />
                  ))}
                </ul>
              ) : total === 0 ? (
                <EmptyState
                  readOnly={readOnly}
                  a11y={ro.a11y}
                  onAdd={() => setDialog({ kind: "add" })}
                  onImportCsv={() => setDialog({ kind: "csv" })}
                  onImport={() => setDialog({ kind: "import" })}
                />
              ) : visible.length === 0 ? (
                <p className="no-results" role="status">
                  {query.trim() !== "" ? `No ${filterLabel(activeFilter)} match “${query.trim()}”.` : `No ${filterLabel(activeFilter)}.`}
                </p>
              ) : (
                <>
                  {query.trim() !== "" || activeFilter.kind !== "all" ? (
                    <p className="sr-only" role="status">
                      {visible.length} of {total} entries shown
                    </p>
                  ) : null}
                  <ul className="entries">
                    {visible.map((entry) => (
                      <EntryCard
                        key={entry.id}
                        entry={entry}
                        expanded={expandedId === entry.id}
                        onToggle={() => setExpandedId((id) => (id === entry.id ? null : entry.id))}
                        onAction={onAction}
                        onToggleFavorite={() => void toggleFavorite(entry)}
                        onFilterTag={(tag) => setFilter({ kind: "tag", tag })}
                      />
                    ))}
                  </ul>
                </>
              )}
            </>
          )}
        </main>

        <footer className="vault-footer muted small">
          <p>
            Locks after {formatDuration(info.idleLockSeconds)} without activity · Copied passwords are cleared from the
            clipboard after 20 s
          </p>
          <p className="vault-footer-version">
            <AppVersion version={info.version} />
          </p>
        </footer>

        {dialog?.kind === "add" ? <AddEntryDialog entries={entries ?? []} kinds={info.format >= 7} onClose={closeDialog} onSaved={saved("Entry created.")} /> : null}
        {dialog?.kind === "import" ? <ImportDialog onClose={closeDialog} onSaved={saved("Token imported.")} /> : null}
        {dialog?.kind === "csv" ? (
          <CsvImportDialog
            onClose={closeDialog}
            onImported={() => {
              setDialog(null);
              reloadEntries();
            }}
          />
        ) : null}
        {dialog?.kind === "export" ? <ExportDialog onClose={closeDialog} /> : null}
        {dialog?.kind === "changePassword" ? (
          <ChangePasswordDialog
            entry={dialog.entry}
            onClose={closeDialog}
            onSaved={saved("Saved password changed. The old one is now Previous password 1.")}
          />
        ) : null}
        {dialog?.kind === "edit" ? (
          dialog.entry.details !== null ? (
            <EditContentDialog entry={dialog.entry} onClose={closeDialog} onSaved={(d) => saved("Entry saved.")(withDetails(dialog.entry, d))} />
          ) : (
            <EditEntryDialog entry={dialog.entry} onClose={closeDialog} onSaved={saved("Entry saved.")} />
          )
        ) : null}
        {dialog?.kind === "fields" ? <FieldsDialog entry={dialog.entry} firstTotp={!(entries ?? []).some((e) => e.details?.fields.some((f) => f.kind === "totp"))} onClose={closeDialog} onChanged={(d) => upsert(withDetails(dialog.entry, d))} /> : null}
        {dialog?.kind === "rotate" ? (
          <RotateDialog
            entry={dialog.entry}
            onClose={closeDialog}
            onSaved={saved(
              dialog.entry.kind === "STORED"
                ? "The entry now has a generated password. The saved one is now Previous password 1."
                : "New password created. The old one is now Previous password 1.",
            )}
          />
        ) : null}
        {dialog?.kind === "delete" ? (
          <ConfirmDialog title={`Delete ${dialog.entry.site}?`} confirmLabel="Delete" tone="danger" onClose={closeDialog} onConfirm={() => remove(dialog.entry)}>
            {dialog.entry.kind === "STORED" ? (
              <p>
                The entry and its saved password
                {dialog.entry.historyCount > 0 ? " (and its previous passwords)" : ""} are removed from the vault. This cannot be
                undone.
              </p>
            ) : (
              <p>
                The entry and its token{dialog.entry.historyCount > 0 ? " (and its previous passwords)" : ""} are removed from
                the vault. Without the token the password cannot be created again, so copy the token first if you might still
                need it.
              </p>
            )}
          </ConfirmDialog>
        ) : null}
        {dialog?.kind === "security" ? <SecurityDialog onClose={closeDialog} /> : null}
        {dialog?.kind === "browsers" ? <BrowsersDialog onClose={closeDialog} /> : null}
        {dialog?.kind === "health" ? <HealthDialog onClose={closeDialog} onShow={showEntry} onTrashed={(trashed) => setEntries((list) => (list ?? []).filter((e) => e.id !== trashed.id))} /> : null}
        {dialog?.kind === "renameTag" ? <RenameTagDialog tag={dialog.tag} count={dialog.count} onClose={closeDialog} onRenamed={tagRenamed} /> : null}
        {dialog?.kind === "quit" ? (
          <ConfirmDialog title="Quit the app?" confirmLabel="Quit" onClose={closeDialog} onConfirm={quit}>
            <p>The app stops and locks the vault. To use it again, start the app again.</p>
          </ConfirmDialog>
        ) : null}
      </div>
    </RepromptProvider>
  );
}

/** What the list shows besides the search: everything, the favourites, or the entries with a tag. */
type Filter = { kind: "all" } | { kind: "favorites" } | { kind: "expiring" } | { kind: "tag"; tag: string };

/** Expired, or expiring within 30 days. */
const isExpiring = (entry: Entry): boolean => expiryState(entry.details?.expires ?? null) !== null;

function matchesFilter(entry: Entry, filter: Filter): boolean {
  switch (filter.kind) {
    case "all":
      return true;
    case "favorites":
      return isFavorite(entry);
    case "expiring":
      return isExpiring(entry);
    case "tag":
      return hasTag(entry, filter.tag);
  }
}

const filterLabel = (filter: Filter): string =>
  filter.kind === "favorites" ? "favourites" : filter.kind === "expiring" ? "entries that expire soon" : filter.kind === "tag" ? `entries tagged ${filter.tag}` : "entries";

/** The filters of the list: all entries, favourites, and every tag (a saved tag filter replaces folders). */
function FilterBar({
  filter,
  total,
  favorites,
  expiring,
  tags,
  onChange,
  rename,
}: {
  filter: Filter;
  total: number;
  favorites: number;
  expiring: number;
  tags: { tag: string; count: number }[];
  onChange: (filter: Filter) => void;
  /** The button that renames the tag of the active filter, if a tag filter is active. */
  rename: ReactNode;
}) {
  if (favorites === 0 && expiring === 0 && tags.length === 0) return null;
  const chip = (key: string, pressed: boolean, next: Filter, label: ReactNode, count: number, name: string) => (
    <button key={key} type="button" className="filter-chip" aria-pressed={pressed} onClick={() => onChange(next)} aria-label={`${name}, ${count}`}>
      {label} <span className="filter-count">{count}</span>
    </button>
  );
  return (
    <nav className="filters" aria-label="Filter entries">
      {chip("all", filter.kind === "all", { kind: "all" }, "All", total, "All entries")}
      {favorites > 0
        ? chip(
            "favorites",
            filter.kind === "favorites",
            { kind: "favorites" },
            <>
              <StarIcon className="icon-inline" /> Favourites
            </>,
            favorites,
            "Favourites",
          )
        : null}
      {expiring > 0
        ? chip(
            "expiring",
            filter.kind === "expiring",
            { kind: "expiring" },
            <>
              <ClockIcon className="icon-inline" /> Expiring
            </>,
            expiring,
            "Expired or expiring within 30 days",
          )
        : null}
      {tags.map((t) =>
        chip(
          `tag:${t.tag}`,
          filter.kind === "tag" && filter.tag.toLowerCase() === t.tag.toLowerCase(),
          { kind: "tag", tag: t.tag },
          <>
            <TagIcon className="icon-inline" /> {t.tag}
          </>,
          t.count,
          `Tag ${t.tag}`,
        ),
      )}
      {rename}
    </nav>
  );
}

function EmptyState({ readOnly, a11y, onAdd, onImportCsv, onImport }: { readOnly: boolean; a11y: ReturnType<typeof useReadOnlyControl>["a11y"]; onAdd: () => void; onImportCsv: () => void; onImport: () => void }) {
  const title = readOnly ? READ_ONLY_HINT : undefined;
  return (
    <section className="empty card" aria-labelledby="empty-title">
      <div className="empty-icon">
        <KeyIcon />
      </div>
      <h2 id="empty-title">No entries yet</h2>
      <p className="muted">
        Create an entry for each website. Generated passwords are generated from the vault's key and the entry's token
        whenever you need them – the vault stores only the token. Passwords you already use can be saved or imported from a CSV export.
      </p>
      <div className="empty-actions">
        <button type="button" className="button button-primary" onClick={onAdd} disabled={readOnly} title={title} {...a11y}>
          <PlusIcon /> New entry
        </button>
        <button type="button" className="button" onClick={onImportCsv} disabled={readOnly} title={title} {...a11y}>
          <ImportIcon /> Import from a file
        </button>
        <button type="button" className="button" onClick={onImport} disabled={readOnly} title={title} {...a11y}>
          <ImportIcon /> Import token
        </button>
      </div>
    </section>
  );
}
