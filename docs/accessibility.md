# Accessibility

The web UI aims at [WCAG 2.2](https://www.w3.org/TR/WCAG22/) level AA. This page lists the audit of
December 2026, what was fixed, and how the tests keep it so.

## Scope and method

Every screen and dialog, in light and dark mode, in English and German: unlock, create vault,
recovery, vault list (also its selection mode for the export of chosen entries), every entry kind (opened, edit, fields, attachments, passwords), trash, import
(file, token), export, password health, security (with its devices and their removal), browsers, manage vaults, the menus, the toasts and
the language switch.

- **Automated:** [axe-core](https://github.com/dequelabs/axe-core) with the WCAG 2.0–2.2 A/AA rules
  and best practices, over all screens and dialogs: in the unit tests (jsdom, structure only) and once
  in a browser (both themes, 1024 px and 320 px wide, colour contrast included).
- **Contrast:** computed from the CSS variables of both themes (`web/src/styles/base.css`).
- **By hand:** keyboard paths, focus order, trapping and return, focus visibility under the sticky
  bars, live regions, labels and errors, target size, reflow at 320 px (= 1280 px at 400 % zoom),
  reduced motion, page language.

Severity: **high** blocks a task, **medium** makes it hard, **low** is a nuisance.

## Findings

| # | Criterion (level) | Finding | Severity | Fix | Status |
|---|---|---|---|---|---|
| 1 | 1.4.3 Contrast (AA) | Light theme: `--text-faint` (dates, placeholders, "optional", hints) was 3.3–3.8:1. | medium | `#7d8492` → `#636a77` (4.6–5.1:1). | fixed |
| 2 | 1.4.3 Contrast (AA) | Dark theme: `--text-faint` on the hover surface was 4.4:1. | low | `#7f8796` → `#8b93a1` (5.2–6.1:1). | fixed |
| 3 | 1.4.11 Non-text contrast (AA) | The border of text fields and selects was 1.5–1.8:1 in both themes, so an empty field had no visible boundary. | medium | New token `--border-input`: light `#858c98` (3.1–3.4:1), dark `#6b7280` (3.3–3.9:1). | fixed |
| 4 | 2.4.11 Focus not obscured (AA) | Tabbing backwards through the list put focused rows fully under the sticky top bar (6 of 56 controls at 320 px); the sticky dialog head could do the same in long dialogs. | medium | `scroll-padding` on the page (top bar, toasts) and in dialogs (head). | fixed |
| 5 | 1.4.10 Reflow (AA) | At 320 px the top bar was 8 px too wide: the Quit button was cut off and the page scrolled sideways. | medium | The top bar may wrap; narrower icon buttons below 480 px. | fixed |
| 6 | 1.4.10 Reflow (AA) | At 320 px the language select's text ran under its chevron. | low | Room for the chevron; the select wraps below its label. | fixed |
| 7 | 4.1.3 Status messages (AA) | A browser pairing request or browser request appearing while the vault is open was not announced; the password-health result replaced its "checking" status with a new region (not announced by every screen reader). | medium | A status region that exists from the start announces requests; one persistent status region in the health dialog. | fixed |
| 8 | 2.4.7 Focus visible (AA) | Text fields drew focus only with `box-shadow` and `outline: none`, which disappears in forced-colours mode (Windows high contrast). The ring was also faint. | low | Transparent outline (shown in forced colours) plus a solid 2 px ring in `--focus`. | fixed |
| 9 | 2.1.4 Character key shortcuts (A) | "/" moves the focus to the search and could not be turned off (speech input can "type" it by accident). | medium | Checkbox in the footer ("Key / jumps to the search"), saved in this browser; the hint in the search field goes with it. | fixed |
| 10 | 2.5.3 Label in name (A) | The filter chips "All" and "Expiring" were named "All entries, 13" and "Expired or expiring within 30 days, 2": speech commands using the visible label failed. | low | Names start with the visible label ("All, 13"); the longer explanation stays as a tooltip. | fixed |
| 11 | 1.3.1 Info and relationships (A) | Heading levels skipped: "Attachments" (h3) in an opened entry and "Old copies" (h3) on the recovery screen came right below the h1. | low | h2 in these places. | fixed |
| 12 | 3.3.1 Error identification (A) | On the unlock screen and in "Import from a file" the field was marked invalid but the error text was not tied to it, so a screen reader on the field did not read why. | low | `aria-describedby` from the field to the error. | fixed |
| 13 | 2.5.8 Target size (AA) | The "favourite" and "ask for the master passphrase" checkboxes of an entry were 13 px and stacked about 22 px apart; "Learn more" in the security dialog was 20 px high. | low | 16 px boxes 24 px apart or more; the summary is at least 24 px high. | fixed |

Summary: 13 findings, 4 at level A and 9 at level AA; all fixed. axe reported no other violation, in
either theme, at either width.

### Checked and passing

- **Keyboard:** every control is reachable and works by keyboard; menus follow the menu-button pattern
  (arrows, Home/End, Escape back to the button); entries open with Enter/Space.
- **Dialogs:** native modal `<dialog>`; focus starts on the safest control, Tab is kept inside (also
  around hidden views such as "discard changes?"), Escape closes or asks first, and the focus returns
  to the control that opened the dialog (also from a menu item).
- **Names, roles, states:** icon buttons have names; toggles use `aria-pressed`, disclosures
  `aria-expanded`/`aria-controls`; decorative icons are hidden.
- **Sort by:** a native `<select>` with a visible label next to the search (keyboard and screen
  reader support of the browser); in the filter *Expiring* a hint next to it, linked with
  `aria-describedby`, says that the earliest expiry comes first there.
- **Selection mode** (*Export selected…*): a native checkbox per entry, named "Select <title>"; "Select all
  shown" is a native checkbox too (mixed state when some shown entries are ticked); the count is a status
  region; entering the mode moves the focus to "Select all shown", *Done* back to the list heading.
- **Live regions:** toasts live in a polite and an assertive region that exist before any toast;
  errors use `role="alert"`; a toast stays while hovered or focused.
- **Target size (2.5.8):** every other target is at least 24 × 24 px, or 24 px apart from its
  neighbours (inline text links are exempt).
- **Landmarks, headings, language:** `header`, `main`, `nav`, `footer`; one h1 per screen; `<html lang>`
  follows the chosen language, options of the language select carry their own `lang`.
- **Reduced motion:** animations and transitions shrink to 1 ms under `prefers-reduced-motion`.

### Left as is

- The show/hide buttons of secrets change their name ("Show …"/"Hide …") and also set
  `aria-pressed`. This is redundant, not wrong; tests and users rely on the names.
- Long password policies in the list are cut with an ellipsis on narrow screens; the full text is in
  the opened entry.

## Keeping it so

`npm test` (also run by `mvn verify`) runs:

- `web/src/test/a11y.test.tsx`: axe over every screen and dialog listed above, in English and German,
  plus the keyboard paths (focus trap both ways, focus return, menus, "/" and its switch, filter names)
  and the live regions.
- `web/src/styles/contrast.test.ts`: the contrast of every text and control token pair, light and dark.
  A new colour token that carries text or marks a control belongs in its lists.

jsdom has no style sheets or layout, so contrast, reflow and focus obscuring are checked from the
tokens and by hand in a browser; re-check them there after layout changes.
