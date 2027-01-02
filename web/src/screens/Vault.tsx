import { useCallback, useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { api, ApiError, isEntryChanged, isReadOnlyRefusal } from "../api/client";
import type { ConflictMark, Entry } from "../api/types";
import { LanguageSelect } from "../components/LanguageSelect";
import { AppVersion } from "../components/AppVersion";
import { Brand, useOpenFavicon } from "../components/Brand";
import { ConfirmDialog } from "../components/Dialog";
import { CsvImportDialog } from "../components/CsvImportDialog";
import { AddEntryDialog, ChangePasswordDialog, EditEntryDialog, ImportDialog, RotateDialog } from "../components/EntryDialogs";
import { EntryCard, type EntryAction, type SecondVersion } from "../components/EntryCard";
import { ExportDialog } from "../components/ExportDialog";
import { FieldsDialog } from "../components/FieldsDialog";
import { EditContentDialog } from "../components/KindEntryForms";
import { withDetails } from "../lib/entryModel";
import { RenameTagDialog } from "../components/RenameTagDialog";
import { HealthDialog } from "../components/HealthDialog";
import type { TagRename } from "../api/types";
import { AlertIcon, ClockIcon, EditIcon, GlobeIcon, ImportIcon, KeyIcon, LockIcon, PlusIcon, PowerIcon, SearchIcon, ShieldIcon, StarIcon, TagIcon, TrashIcon } from "../components/Icons";
import { TrashView } from "../components/TrashView";
import { RepromptProvider } from "../components/Reprompt";
import { MenuButton } from "../components/MenuButton";
import { ReadOnlyBanner, readOnlyHint, useReadOnlyControl, writeTitle } from "../components/ReadOnly";
import { SecurityDialog } from "../components/SecurityDialog";
import { RekeyDialog } from "../components/RekeyDialog";
import { RotationDialog } from "../components/RotationDialog";
import { BrowserRequests } from "../components/BrowserRequests";
import { BrowsersDialog } from "../components/BrowsersDialog";
import { HeldSlotsBanner, SyncDialog, SyncStateIcon, syncButtonText, useHeldSlots } from "../components/SyncDialog";
import { VaultSwitcher } from "../components/VaultSwitcher";
import { useApp } from "../context";
import { getLocale, t, useI18n } from "../i18n";
import { formatDuration } from "../lib/format";
import { compareEntries, filterEntries } from "../lib/search";
import { entryComparator, saveSort, savedSort, SORT_ORDERS, type SortOrder } from "../lib/sort";
import { allTags, compareExpiry, contentOf, detailsOf, expiryState, hasTag, isFavorite } from "../lib/entryModel";
import { useIdleTimeout } from "../lib/useIdleTimeout";
import { useApiKeepAlive } from "../lib/useKeepAlive";

type DialogState =
  | { kind: "add" }
  | { kind: "import" }
  | { kind: "csv" }
  | { kind: "export" }
  | { kind: "exportSelected" }
  | { kind: "quit" }
  | { kind: "security"; mode?: "master" | "recovery" }
  | { kind: "rekey" }
  | { kind: "rotation" }
  | { kind: "browsers" }
  | { kind: "sync" }
  | { kind: "renameTag"; tag: string; count: number }
  | { kind: "health"; focus?: string }
  | { kind: "deleteVersion"; entry: Entry; main: ConflictMark["main"] }
  | { kind: EntryAction; entry: Entry }
  | null;

/** `changes`: another number than before says that the entries were replaced without this screen. */
export function Vault({ changes }: { changes: number }) {
  const { info, notify, handleError, lock, quit, refreshInfo } = useApp();
  const { t, language } = useI18n();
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
  const loading = useRef(false);
  /** A change made in this tab. A list that is on its way may be from before it, so it is asked for again. */
  const changeEntries = (change: (list: Entry[]) => Entry[]) => {
    setEntries((list) => change(list ?? []));
    if (loading.current) reloadEntries();
  };

  // info.merges: the folder sync merged another computer's change in the background
  useEffect(() => {
    let cancelled = false;
    loading.current = true;
    api.listEntries().then(
      (list) => {
        if (cancelled) return;
        loading.current = false;
        setEntries(list);
      },
      (err: unknown) => {
        if (cancelled) return;
        loading.current = false;
        if (err instanceof ApiError && err.superseded) reloadEntries(); // the app that runs now was not asked yet
        else handleError(err);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [handleError, loadCount, info.merges, changes]);

  const held = useHeldSlots();

  useIdleTimeout(
    info.idleLockSeconds,
    useCallback(() => void lock("idle"), [lock]),
  );

  // Keep-alive: while the user is active in this tab, tell the server (at most once a
  // minute), so its idle lock fires only when the user is really idle.
  useApiKeepAlive(api.ping, handleError);

  // Pending "scroll to the saved entry" timer; cleared on unmount.
  const scrollTimer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(scrollTimer.current), []);

  // "/" focuses the search field (unless typing somewhere already). A single-key shortcut can be
  // set off in the footer (WCAG 2.1.4: speech input may "type" it by accident).
  const [slashShortcut, setSlashShortcut] = useState(slashShortcutOn);
  useEffect(() => {
    if (!slashShortcut) return;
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
  }, [slashShortcut]);

  // A tag filter is what a folder is elsewhere (concept, non-goals). It is kept while the vault is
  // open, in memory only: tag names never go into the browser's storage.
  const [filter, setFilter] = useState<Filter>({ kind: "all" });
  const tags = useMemo(() => allTags(entries ?? []), [entries]);
  const favoriteCount = useMemo(() => (entries ?? []).filter(isFavorite).length, [entries]);
  const expiringCount = useMemo(() => (entries ?? []).filter(isExpiring).length, [entries]);
  const conflictCount = useMemo(() => (entries ?? []).filter(isConflict).length, [entries]);
  const activeFilter: Filter =
    (filter.kind === "tag" && !tags.some((t) => t.tag.toLowerCase() === filter.tag.toLowerCase())) || (filter.kind === "favorites" && favoriteCount === 0) || (filter.kind === "expiring" && expiringCount === 0) || (filter.kind === "conflicts" && conflictCount === 0)
      ? { kind: "all" }
      : filter;
  const filterKey = activeFilter.kind === "tag" ? `tag:${activeFilter.tag}` : activeFilter.kind;
  // The order of the list, the search results and the selection: a choice of this browser.
  const [sort, setSort] = useState<SortOrder>(savedSort);
  const chooseSort = (order: SortOrder) => {
    setSort(order);
    saveSort(order);
  };
  // the language is what the collator depends on (getLocale follows it)
  const order = useMemo(() => entryComparator(sort, getLocale()), [sort, language]);
  const visible = useMemo(() => {
    const base = (entries ?? []).filter((e) => matchesFilter(e, activeFilter));
    const found = filterEntries(base, query);
    // expiring: the earliest first, whatever the order; otherwise favourites first, then the order
    return activeFilter.kind === "expiring" ? found.sort((a, b) => compareExpiry(a.details?.expires ?? null, b.details?.expires ?? null) || order(a, b)) : found.sort(order);
    // activeFilter is the same while filterKey is
  }, [entries, query, filterKey, order]);

  const toggleFavorite = async (entry: Entry) => {
    if (entry.details === null) return;
    const d = detailsOf(entry);
    if (d === null) return;
    try {
      upsert(withDetails(entry, await api.editContent(entry.id, { ...contentOf(d), favorite: !d.favorite }, d)));
    } catch (err) {
      if (isEntryChanged(err)) {
        notify(t("vault.toast.changedElsewhere", { title: entry.site }), "error");
        reloadEntries();
        return;
      }
      handleError(err);
      if (isReadOnlyRefusal(err)) void refreshInfo();
    }
  };

  // "Open in Hatchlock" beside a login's findings in the browser: the password check, at that entry, in one tab
  const healthFocus = info.bridge?.healthFocus ?? null;
  const shownFocus = useRef<string | null>(null);
  useEffect(() => {
    if (healthFocus === null || shownFocus.current === healthFocus.id) return;
    shownFocus.current = healthFocus.id;
    if (dialog === null) {
      setDialog({ kind: "health", focus: healthFocus.entry });
    } else {
      // never over what the user is doing: a notice instead, and the check stays one click away
      const title = (entries ?? []).find((e) => e.id === healthFocus.entry)?.site ?? "";
      notify(t("security.healthFocus.later", { title }), "info");
    }
    api.healthFocusShown(healthFocus.id).catch(() => {
      // another tab showed it first, or it expired: this one shows it anyway
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only a new request opens or notifies
  }, [healthFocus]);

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
    notify(t("vault.toast.tagRenamed", { tag: result.tag, count: result.changed }), "success");
    if (result.skipped.length > 0) {
      notify(t("vault.toast.tagSkipped", { names: result.skipped.join(", "), count: result.skipped.length }), "info");
    }
  };

  const upsert = (entry: Entry) => {
    changeEntries((list) => [...list.filter((e) => e.id !== entry.id), entry].sort(compareEntries));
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
      changeEntries((list) => list.filter((e) => e.id !== entry.id));
      setDialog(null);
      notify(t("vault.toast.deleted", { site: entry.site }), "success");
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
      notify(t("vault.toast.restored", { site: entry.site }), "success");
      focusRestored();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409 && !isReadOnlyRefusal(err)) {
        // not in the trash (any more): restored meanwhile, e.g. in the Trash view or another tab
        notify(t("vault.toast.notInTrash", { site: entry.site }), "info");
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
      changeEntries((list) => list.filter((e) => e.id !== entry.id));
      headingRef.current?.focus(); // its card, which had the focus, is gone
      notify(t("vault.toast.movedToTrash", { site: entry.site }), "success", { label: t("common.undo"), onSelect: () => void restore(entry) });
    } catch (err) {
      handleError(err);
      if (isReadOnlyRefusal(err)) void refreshInfo();
    }
  };
  // Conflict copies (concept folder-sync 9.2): keep one version, delete the other.
  const keepVersion = async (entry: Entry) => {
    try {
      const kept = await api.keepConflictVersion(entry.id);
      notify(t("vault.conflict.kept", { site: entry.site }), "success");
      setExpandedId(kept.id);
      setFocusEntry(kept.id);
      reloadEntries();
    } catch (err) {
      handleError(err);
      if (isReadOnlyRefusal(err)) void refreshInfo();
    }
  };
  const deleteVersion = async (entry: Entry) => {
    try {
      await api.deleteConflictVersion(entry.id);
      changeEntries((list) => list.filter((e) => e.id !== entry.id));
      setDialog(null);
      headingRef.current?.focus();
      notify(t("vault.conflict.deleted", { site: entry.site }), "success");
    } catch (err) {
      setDialog(null);
      handleError(err);
      if (isReadOnlyRefusal(err)) void refreshInfo();
    }
  };
  // What is left after the deletion is asked for anew: the other version may have been deleted since the list was read.
  const askDeleteVersion = async (entry: Entry) => {
    try {
      const { conflict } = await api.entryDetails(entry.id);
      setDialog({ kind: "deleteVersion", entry, main: conflict?.main ?? "gone" });
    } catch (err) {
      handleError(err);
    }
  };
  const conflictOf = (entry: Entry) => {
    const mark = entry.details?.conflict;
    if (mark == null) return undefined;
    const found = (entries ?? []).find((e) => e.id === mark.of);
    // the list has no entry of the trash: one that is not in it was moved there, unless the server said it is gone
    const main: SecondVersion["main"] =
      found !== undefined ? { at: "entry", title: found.site, updated: found.updated } : { at: mark.main === "gone" ? "gone" : "trash" };
    return { why: mark.why, main, mainAttachments: mark.mainAttachments, onKeep: () => void keepVersion(entry), onDelete: () => void askDeleteVersion(entry) };
  };

  const onAction = (kind: EntryAction, entry: Entry) => {
    if (kind === "delete" && entry.details !== null) void moveToTrash(entry);
    else setDialog({ kind, entry });
  };

  // Selection mode (export of chosen entries): ids only, in memory, kept while searching and filtering.
  const [selecting, setSelecting] = useState(false);
  const [selected, setSelected] = useState<ReadonlySet<string>>(() => new Set());
  const selectAllRef = useRef<HTMLInputElement>(null);
  const selectedEntries = useMemo(() => (entries ?? []).filter((e) => selected.has(e.id)).sort(order), [entries, selected, order]);
  const selectedShown = visible.filter((e) => selected.has(e.id)).length;
  const startSelecting = () => {
    setSelecting(true);
    setShowTrash(false);
    window.setTimeout(() => selectAllRef.current?.focus(), 0);
  };
  const stopSelecting = () => {
    setSelecting(false);
    setSelected(new Set());
    window.setTimeout(() => headingRef.current?.focus(), 0);
  };
  const choose = (ids: readonly string[], on: boolean) =>
    setSelected((current) => {
      const next = new Set(current);
      for (const id of ids) {
        if (on) next.add(id);
        else next.delete(id);
      }
      return next;
    });
  useEffect(() => {
    if (selectAllRef.current) selectAllRef.current.indeterminate = selectedShown > 0 && selectedShown < visible.length;
  });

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
              <VaultSwitcher unlocked onMerged={reloadEntries} />
              <button type="button" className="button button-ghost" onClick={() => setDialog({ kind: "security" })}>
                <ShieldIcon /> <span>{t("vault.top.security")}</span>
              </button>
              <button type="button" className="button button-ghost" onClick={() => setDialog({ kind: "sync" })} title={syncButtonText(info.sync)}>
                <SyncStateIcon sync={info.sync} /> <span>{t("sync.header")}</span>
              </button>
              <button type="button" className="button button-ghost" onClick={() => setDialog({ kind: "browsers" })}>
                <GlobeIcon /> <span>{t("vault.top.browsers")}</span>
              </button>
              <button type="button" className="button button-ghost" onClick={() => void lock("manual")}>
                <LockIcon /> <span>{t("vault.top.lock")}</span>
              </button>
              <button type="button" className="button button-ghost" onClick={() => setDialog({ kind: "quit" })}>
                <PowerIcon /> <span>{t("vault.top.quit")}</span>
              </button>
            </div>
          </div>
        </header>

        <main className="vault" aria-busy={entries === null}>
          <ReadOnlyBanner readOnly={info.readOnly} />
          {info.rotation ? (
            <section className="warning rotation-banner" aria-label={t("rotation.title")}>
              <AlertIcon />
              <p>
                {info.rotation.open > 0 ? t("rekey.banner.text", { count: info.rotation.open }) : t("rekey.banner.done")}
              </p>
              <button type="button" className="button button-sm" onClick={() => setDialog({ kind: "rotation" })}>
                {t("rekey.banner.open")}
              </button>
            </section>
          ) : null}
          <HeldSlotsBanner held={held} waits={info.masterAtUnlock === "WAITS"} onReview={() => setDialog({ kind: "sync" })} />
          <BrowserRequests entries={entries} onEntriesChanged={reloadEntries} />
          {showTrash ? (
            <TrashView onBack={closeTrash} onRestored={upsert} />
          ) : (
            <>
              <div className="vault-head">
                <h1 ref={headingRef} tabIndex={-1}>
                  {t("vault.list.title")} {entries !== null ? <span className="count">{total}</span> : null}
                </h1>
                <div className="vault-head-actions">
                  {ro.reason}
                  {info.format >= 7 ? (
                    <button ref={trashButtonRef} type="button" className="button button-ghost trash-button" title={t("vault.list.trash")} onClick={() => setShowTrash(true)}>
                      <TrashIcon /> <span className="trash-label">{t("vault.list.trash")}</span>
                    </button>
                  ) : null}
                  {total > 0 ? (
                    <button type="button" className="button button-ghost" onClick={() => setDialog({ kind: "health" })}>
                      <ShieldIcon /> <span>{t("vault.list.checkPasswords")}</span>
                    </button>
                  ) : null}
                  <MenuButton
                    name={t("vault.list.ioMenuName")}
                    label={
                      <>
                        <ImportIcon /> {t("vault.list.ioMenuLabel")}
                      </>
                    }
                    items={[
                      { label: t("vault.list.importFileMenu"), onSelect: () => setDialog({ kind: "csv" }), disabled: readOnly, ...(readOnlyTitle ? { title: readOnlyTitle } : {}), ...menuReason },
                      { label: t("vault.list.importTokenMenu"), onSelect: () => setDialog({ kind: "import" }), disabled: readOnly, ...(readOnlyTitle ? { title: readOnlyTitle } : {}), ...menuReason },
                      { label: t("vault.list.exportMenu"), onSelect: () => setDialog({ kind: "export" }) },
                      ...(total > 0 ? [{ label: t("vault.list.exportSelectedMenu"), onSelect: startSelecting }] : []),
                    ]}
                  />
                  <button type="button" className="button button-primary" onClick={() => setDialog({ kind: "add" })} disabled={readOnly} title={readOnlyTitle} {...ro.a11y}>
                    <PlusIcon /> {t("vault.list.newEntry")}
                  </button>
                </div>
              </div>

              {total > 0 ? (
                <div className="list-tools">
                  <div className="search">
                    <SearchIcon className="search-icon" />
                    <label htmlFor="search" className="sr-only">
                      {t("vault.list.search")}
                    </label>
                    <input
                      ref={searchRef}
                      id="search"
                      className="input search-input"
                      type="search"
                      placeholder={t("vault.list.search")}
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Escape") setQuery("");
                      }}
                      autoComplete="off"
                      spellCheck={false}
                    />
                    {slashShortcut ? (
                      <kbd className="search-kbd" aria-hidden="true">
                        /
                      </kbd>
                    ) : null}
                  </div>
                  <SortSelect value={sort} onChange={chooseSort} expiring={activeFilter.kind === "expiring"} />
                </div>
              ) : null}
              {conflictCount > 0 && activeFilter.kind !== "conflicts" ? (
                <div className="conflict-banner warning small" role="status">
                  <AlertIcon />
                  <span>{t("vault.conflict.banner", { count: conflictCount })}</span>
                  <button type="button" className="button button-sm" onClick={() => setFilter({ kind: "conflicts" })}>
                    {t("vault.conflict.review")}
                  </button>
                </div>
              ) : null}
              {total > 0 ? (
                <FilterBar
                  filter={activeFilter}
                  total={total}
                  favorites={favoriteCount}
                  expiring={expiringCount}
                  conflicts={conflictCount}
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
                        <EditIcon /> {t("vault.list.renameTag")}
                      </button>
                    ) : null
                  }
                />
              ) : null}

              {selecting && total > 0 ? (
                <section className="selection-bar" aria-label={t("vault.select.region")}>
                  <label className="check-label">
                    <input
                      ref={selectAllRef}
                      type="checkbox"
                      checked={visible.length > 0 && selectedShown === visible.length}
                      disabled={visible.length === 0}
                      onChange={(e) => choose(visible.map((v) => v.id), e.target.checked)}
                    />{" "}
                    {t("vault.select.all")}
                  </label>
                  <p className="selection-status" role="status">
                    {selectedEntries.length === 0
                      ? t("vault.select.noneYet")
                      : selectedEntries.length > selectedShown
                        ? `${t("vault.select.count", { count: selectedEntries.length })} (${t("vault.select.hidden", { count: selectedEntries.length - selectedShown })})`
                        : t("vault.select.count", { count: selectedEntries.length })}
                  </p>
                  <div className="selection-actions">
                    <button type="button" className="button button-primary button-sm" disabled={selectedEntries.length === 0} onClick={() => setDialog({ kind: "exportSelected" })}>
                      {t("vault.select.export")}
                    </button>
                    <button type="button" className="button button-sm" onClick={stopSelecting}>
                      {t("vault.select.done")}
                    </button>
                  </div>
                </section>
              ) : null}

              {entries === null ? (
                <ul className="entries" aria-label={t("vault.list.loading")}>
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
                  {noResults(activeFilter, query.trim())}
                </p>
              ) : (
                <>
                  {query.trim() !== "" || activeFilter.kind !== "all" ? (
                    <p className="sr-only" role="status">
                      {t("vault.list.shown", { shown: visible.length, count: total })}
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
                        {...(conflictOf(entry) ? { conflict: conflictOf(entry)! } : {})}
                        {...(selecting ? { selection: { selected: selected.has(entry.id), onChange: (on: boolean) => choose([entry.id], on) } } : {})}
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
            {t("vault.footer.locks", { duration: formatDuration(info.idleLockSeconds) })}
          </p>
          <p className="vault-footer-version">
            <AppVersion version={info.version} />
          </p>
          <div className="footer-settings">
            <LanguageSelect />
            <label className="shortcut-toggle">
              <input
                type="checkbox"
                checked={slashShortcut}
                onChange={(e) => {
                  setSlashShortcut(e.target.checked);
                  saveSlashShortcut(e.target.checked);
                }}
              />{" "}
              {t("vault.footer.slashShortcut")}
            </label>
          </div>
        </footer>

        {dialog?.kind === "add" ? <AddEntryDialog entries={entries ?? []} kinds={info.format >= 7} onClose={closeDialog} onSaved={saved(t("vault.toast.created"))} /> : null}
        {dialog?.kind === "import" ? <ImportDialog onClose={closeDialog} onSaved={saved(t("vault.toast.tokenImported"))} /> : null}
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
        {dialog?.kind === "exportSelected" ? (
          <ExportDialog onClose={closeDialog} selection={selectedEntries} onExported={stopSelecting} onEntryGone={reloadEntries} />
        ) : null}
        {dialog?.kind === "changePassword" ? (
          <ChangePasswordDialog
            entry={dialog.entry}
            onClose={closeDialog}
            onSaved={saved(t("vault.toast.passwordChanged"))}
          />
        ) : null}
        {dialog?.kind === "edit" ? (
          dialog.entry.details !== null ? (
            <EditContentDialog entry={dialog.entry} onClose={closeDialog} onChangedElsewhere={reloadEntries} onSaved={(d) => saved(t("vault.toast.saved"))(withDetails(dialog.entry, d))} />
          ) : (
            <EditEntryDialog entry={dialog.entry} onClose={closeDialog} onChangedElsewhere={reloadEntries} onSaved={saved(t("vault.toast.saved"))} />
          )
        ) : null}
        {dialog?.kind === "fields" ? <FieldsDialog entry={dialog.entry} firstTotp={!(entries ?? []).some((e) => e.details?.fields.some((f) => f.kind === "totp"))} onClose={closeDialog} onChangedElsewhere={reloadEntries} onChanged={(d) => upsert(withDetails(dialog.entry, d))} /> : null}
        {dialog?.kind === "rotate" ? (
          <RotateDialog
            entry={dialog.entry}
            onClose={closeDialog}
            onSaved={saved(
              dialog.entry.kind === "STORED"
                ? t("vault.toast.rotatedStored")
                : t("vault.toast.rotated"),
            )}
          />
        ) : null}
        {dialog?.kind === "deleteVersion" ? (
          <ConfirmDialog
            title={t("vault.conflict.deleteTitle", { site: dialog.entry.site })}
            confirmLabel={t("vault.conflict.delete")}
            tone="danger"
            onClose={closeDialog}
            onConfirm={() => deleteVersion(dialog.entry)}
          >
            <p>{t(DELETE_VERSION_TEXT[dialog.main])}</p>
          </ConfirmDialog>
        ) : null}
        {dialog?.kind === "delete" ? (
          <ConfirmDialog title={t("vault.delete.title", { site: dialog.entry.site })} confirmLabel={t("common.delete")} tone="danger" onClose={closeDialog} onConfirm={() => remove(dialog.entry)}>
            <p>
              {dialog.entry.kind === "STORED"
                ? dialog.entry.historyCount > 0
                  ? t("vault.delete.storedHistory")
                  : t("vault.delete.stored")
                : dialog.entry.historyCount > 0
                  ? t("vault.delete.generatedHistory")
                  : t("vault.delete.generated")}
            </p>
          </ConfirmDialog>
        ) : null}
        {dialog?.kind === "security" ? (
          <SecurityDialog
            onClose={closeDialog}
            initialMode={dialog.mode ?? "status"}
            onRekey={() => setDialog({ kind: "rekey" })}
            onOpenRotation={() => setDialog({ kind: "rotation" })}
          />
        ) : null}
        {dialog?.kind === "rekey" ? (
          <RekeyDialog
            onClose={closeDialog}
            onChangeMaster={() => setDialog({ kind: "security", mode: "master" })}
            onNewRecoveryCode={() => setDialog({ kind: "security", mode: "recovery" })}
            onOpenRotation={() => setDialog({ kind: "rotation" })}
          />
        ) : null}
        {dialog?.kind === "rotation" ? <RotationDialog onClose={closeDialog} entries={entries} onEntriesChanged={reloadEntries} /> : null}
        {dialog?.kind === "browsers" ? <BrowsersDialog onClose={closeDialog} /> : null}
        {dialog?.kind === "sync" ? <SyncDialog held={held} onClose={closeDialog} onEntriesChanged={reloadEntries} onOpenRotation={() => setDialog({ kind: "rotation" })} /> : null}
        {dialog?.kind === "health" ? <HealthDialog focus={dialog.focus} onClose={closeDialog} onShow={showEntry} onTrashed={(trashed) => changeEntries((list) => list.filter((e) => e.id !== trashed.id))} /> : null}
        {dialog?.kind === "renameTag" ? <RenameTagDialog tag={dialog.tag} count={dialog.count} onClose={closeDialog} onRenamed={tagRenamed} /> : null}
        {dialog?.kind === "quit" ? (
          <ConfirmDialog title={t("vault.quit.title")} confirmLabel={t("vault.quit.confirm")} onClose={closeDialog} onConfirm={quit}>
            <p>{t("vault.quit.text")}</p>
          </ConfirmDialog>
        ) : null}
      </div>
    </RepromptProvider>
  );
}

/** Whether "/" focuses the search; a choice of this browser (localStorage), on unless set off. */
const SLASH_SHORTCUT_KEY = "hatchlock.slashShortcut";

function slashShortcutOn(): boolean {
  try {
    return window.localStorage.getItem(SLASH_SHORTCUT_KEY) !== "off";
  } catch {
    return true;
  }
}

function saveSlashShortcut(on: boolean): void {
  try {
    if (on) window.localStorage.removeItem(SLASH_SHORTCUT_KEY);
    else window.localStorage.setItem(SLASH_SHORTCUT_KEY, "off");
  } catch {
    // storage unavailable: the choice lasts until the page is left
  }
}

const SORT_LABELS = {
  name: "vault.sort.nameAsc",
  "-name": "vault.sort.nameDesc",
  "-created": "vault.sort.createdNewest",
  created: "vault.sort.createdOldest",
  "-changed": "vault.sort.changedNewest",
  changed: "vault.sort.changedOldest",
} as const satisfies Record<SortOrder, string>;

/**
 * The order of the list: a native select with a visible label (keyboard and screen readers as
 * the browser provides them). In the filter "Expiring" the earliest expiry comes first; the order
 * only breaks ties there, which the hint below the select says.
 */
function SortSelect({ value, onChange, expiring }: { value: SortOrder; onChange: (order: SortOrder) => void; expiring: boolean }) {
  const { t } = useI18n();
  const id = useId();
  return (
    <div className="sort-select">
      <label htmlFor={id}>{t("vault.sort.label")}</label>
      <select id={id} className="input" value={value} onChange={(e) => onChange(e.target.value as SortOrder)} aria-describedby={expiring ? `${id}-hint` : undefined}>
        {SORT_ORDERS.map((order) => (
          <option key={order} value={order}>
            {t(SORT_LABELS[order])}
          </option>
        ))}
      </select>
      {expiring ? (
        <span id={`${id}-hint`} className="sort-hint muted small">
          {t("vault.sort.expiringHint")}
        </span>
      ) : null}
    </div>
  );
}

/** What the list shows besides the search: everything, the favourites, or the entries with a tag. */
type Filter = { kind: "all" } | { kind: "favorites" } | { kind: "expiring" } | { kind: "conflicts" } | { kind: "tag"; tag: string };

/** What deleting a second version leaves, by where the other version is. */
const DELETE_VERSION_TEXT = {
  entry: "vault.conflict.deleteText",
  trash: "vault.conflict.deleteTextTrash",
  gone: "vault.conflict.deleteTextGone",
} as const;

/** A second version kept by a merge (a conflict copy, concept folder-sync 9.2). */
const isConflict = (entry: Entry): boolean => entry.details?.conflict != null;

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
    case "conflicts":
      return isConflict(entry);
    case "tag":
      return hasTag(entry, filter.tag);
  }
}

/** "No entries.", "No favourites match “x”.": one whole message per filter, so that each language can order it. */
function noResults(filter: Filter, query: string): string {
  if (query === "") {
    switch (filter.kind) {
      case "all":
        return t("vault.noResults.all");
      case "favorites":
        return t("vault.noResults.favorites");
      case "expiring":
        return t("vault.noResults.expiring");
      case "conflicts":
        return t("vault.noResults.conflicts");
      case "tag":
        return t("vault.noResults.tag", { tag: filter.tag });
    }
  }
  switch (filter.kind) {
    case "all":
      return t("vault.noResults.allQuery", { query });
    case "favorites":
      return t("vault.noResults.favoritesQuery", { query });
    case "expiring":
      return t("vault.noResults.expiringQuery", { query });
    case "conflicts":
      return t("vault.noResults.conflictsQuery", { query });
    case "tag":
      return t("vault.noResults.tagQuery", { tag: filter.tag, query });
  }
}

/** The filters of the list: all entries, favourites, and every tag (a saved tag filter replaces folders). */
function FilterBar({
  filter,
  total,
  favorites,
  expiring,
  conflicts,
  tags,
  onChange,
  rename,
}: {
  filter: Filter;
  total: number;
  favorites: number;
  expiring: number;
  conflicts: number;
  tags: { tag: string; count: number }[];
  onChange: (filter: Filter) => void;
  /** The button that renames the tag of the active filter, if a tag filter is active. */
  rename: ReactNode;
}) {
  const { t } = useI18n();
  if (favorites === 0 && expiring === 0 && conflicts === 0 && tags.length === 0) return null;
  // The name starts with the visible label (WCAG 2.5.3, speech input); `title` may explain more.
  const chip = (key: string, pressed: boolean, next: Filter, label: ReactNode, count: number, name: string, title?: string) => (
    <button key={key} type="button" className="filter-chip" aria-pressed={pressed} onClick={() => onChange(next)} aria-label={t("vault.filter.chipName", { name, count })} title={title}>
      {label} <span className="filter-count">{count}</span>
    </button>
  );
  return (
    <nav className="filters" aria-label={t("vault.filter.nav")}>
      {chip("all", filter.kind === "all", { kind: "all" }, t("vault.filter.all"), total, t("vault.filter.all"))}
      {favorites > 0
        ? chip(
            "favorites",
            filter.kind === "favorites",
            { kind: "favorites" },
            <>
              <StarIcon className="icon-inline" /> {t("vault.filter.favorites")}
            </>,
            favorites,
            t("vault.filter.favorites"),
          )
        : null}
      {expiring > 0
        ? chip(
            "expiring",
            filter.kind === "expiring",
            { kind: "expiring" },
            <>
              <ClockIcon className="icon-inline" /> {t("vault.filter.expiring")}
            </>,
            expiring,
            t("vault.filter.expiring"),
            t("vault.filter.expiringName"),
          )
        : null}
      {conflicts > 0
        ? chip(
            "conflicts",
            filter.kind === "conflicts",
            { kind: "conflicts" },
            <>
              <AlertIcon className="icon-inline" /> {t("vault.filter.conflicts")}
            </>,
            conflicts,
            t("vault.filter.conflicts"),
            t("vault.filter.conflictsName"),
          )
        : null}
      {tags.map((tag) =>
        chip(
          `tag:${tag.tag}`,
          filter.kind === "tag" && filter.tag.toLowerCase() === tag.tag.toLowerCase(),
          { kind: "tag", tag: tag.tag },
          <>
            <TagIcon className="icon-inline" /> {tag.tag}
          </>,
          tag.count,
          t("vault.filter.tagName", { tag: tag.tag }),
        ),
      )}
      {rename}
    </nav>
  );
}

function EmptyState({ readOnly, a11y, onAdd, onImportCsv, onImport }: { readOnly: boolean; a11y: ReturnType<typeof useReadOnlyControl>["a11y"]; onAdd: () => void; onImportCsv: () => void; onImport: () => void }) {
  const { t } = useI18n();
  const title = readOnly ? readOnlyHint() : undefined;
  return (
    <section className="empty card" aria-labelledby="empty-title">
      <div className="empty-icon">
        <KeyIcon />
      </div>
      <h2 id="empty-title">{t("vault.empty.title")}</h2>
      <p className="muted">
        {t("vault.empty.text")}
      </p>
      <div className="empty-actions">
        <button type="button" className="button button-primary" onClick={onAdd} disabled={readOnly} title={title} {...a11y}>
          <PlusIcon /> {t("vault.list.newEntry")}
        </button>
        <button type="button" className="button" onClick={onImportCsv} disabled={readOnly} title={title} {...a11y}>
          <ImportIcon /> {t("vault.empty.importFile")}
        </button>
        <button type="button" className="button" onClick={onImport} disabled={readOnly} title={title} {...a11y}>
          <ImportIcon /> {t("vault.empty.importToken")}
        </button>
      </div>
    </section>
  );
}
