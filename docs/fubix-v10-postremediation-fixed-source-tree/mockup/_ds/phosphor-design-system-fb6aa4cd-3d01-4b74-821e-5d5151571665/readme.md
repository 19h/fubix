# Phosphor Design System

A high-contrast, monospace-only interface system for tools built by and for people
who live in a terminal. Square corners, hairline borders, warm-charcoal surfaces,
one magenta accent, and no decoration that does not carry information.

Phosphor is a **from-scratch brand**. No codebase, Figma file, or logo was
supplied. The direction came from the user's brief — *"highly functional and
contrasted design and colors, for hackers… if not web, TUI; if not TUI, it should
look like a terminal, sharp corners, strong contrasts and generally dark"* — plus
two reference sites the user named:

- <https://sn0int.com/> — bracketed `[ nav ]`, dense category link lists, terse
  lowercase module descriptions, version numbers as right-hand rulers.
- <http://dat.ist/> — near-bare monospace page, no chrome, no ornament.

Nothing was copied from either site. They set the *register* (lowercase, dense,
CLI-literate), not the pixels. The name "Phosphor" is a placeholder derived from
CRT phosphor glow — **rename it freely**; there is no real company here.

## Index

| path | what it is |
| --- | --- |
| `styles.css` | the single entry point consumers link — `@import` list only |
| `tokens/` | `fonts.css`, `colors.css`, `typography.css`, `spacing.css`, `borders.css`, `motion.css`, `base.css` |
| `components/ui.css` | the `.ph-*` classes every component renders |
| `components/core/` | `Button`, `IconButton`, `Icon`, `Badge`, `Tag`, `KeyHint` |
| `components/forms/` | `Field`, `Input`, `Select`, `Checkbox`, `Radio`, `Switch` |
| `components/layout/` | `Panel`, `Toolbar`, `ToolbarSpacer`, `ToolbarSep`, `StatusBar`, `Table`, `Tabs` |
| `components/feedback/` | `Dialog`, `Toast`, `Tooltip`, `StatusDot`, `Meter`, `Terminal` |
| `ui_kits/console/` | app surface: auth, workspace, registry, settings (interactive) |
| `ui_kits/registry_site/` | web surface: registry index, module page, docs |
| `guidelines/*.card.html` | foundation specimen cards (Colors, Type, Spacing, Brand) |
| `templates/console-screen/` | starting template: console shell with rail, sidebar, panels, status bar |
| `templates/paste-drop/` | starting template: anonymous gist-style paste page — no accounts, no profile |
| `assets/icons/` | 40 vendored Lucide SVGs (ISC), masked to `currentColor` by `Icon` |
| `thumbnail.html` | project tile |
| `SKILL.md` | Agent Skills front matter for using this system outside this project |

## Components

Every component is a named export, bundled under the project namespace.

**core** — Button, IconButton, Icon, Badge, Tag, KeyHint
**forms** — Field, Input, Select, Checkbox, Radio, Switch
**layout** — Panel, Toolbar, ToolbarSpacer, ToolbarSep, StatusBar, Table, Tabs
**feedback** — Dialog, Toast, Tooltip, StatusDot, Meter, Terminal

Each directory holds `<Name>.jsx`, `<Name>.d.ts` (props contract) and
`<Name>.prompt.md` (what & when + usage), plus one `@dsCard` HTML showing states.

### Intentional additions

No source defined a component inventory, so this is an authored standard set.
Three entries are specific to this brand rather than generic:

- **Icon** — wrapper over the Lucide glyph set (see Iconography), so no screen
  ever hand-rolls an SVG.
- **Terminal** — log/command output block. In this system it replaces the
  activity feed, the spinner, and most empty states.
- **StatusBar** / **KeyHint** — a vim-style status line and shortcut hints,
  because keyboard routes are part of the brand, not an accessibility footnote.

Two omissions are deliberate: there is no Card (use `Panel`) and no Avatar
(identity is rendered as a handle in monospace, e.g. `kpcyrd`).

## Content fundamentals

**Voice.** Terse, factual, lowercase. The product reports; it does not host. Write
like a log line: what happened, to what, how many, how long.

- ✅ `418 subdomains added to scope`
- ✅ `connection timed out after 30s`
- ❌ `Great news — we found some subdomains for you! 🎉`

**Casing.** Body copy, labels, buttons, nav, tab names, tags and placeholders are
all **lowercase**. Only three things are uppercase: 11px caps labels (`SCOPE`,
`API KEY` — done in CSS, authored lowercase), status-bar mode cells (`NORMAL`,
`INSERT`), and badge text (`VERIFIED`, `STALE`). Never Title Case a heading.

**Person.** Second person only when giving an instruction (`check the module
source before running it`). Never first person — the system has no "we". No
"please", no "sorry", no "oops". Failure copy states the cause and, where it
exists, the next command.

**Punctuation.** No exclamation marks. No trailing periods on labels, hints, tab
names, table cells or single-line copy; full stops only inside multi-sentence
prose. Ranges and paths stay literal: `~/.config/phosphor/config.toml`, `0.7.0`,
`198.51.100.24`.

**Numbers.** Always exact and always visible: `418 rows`, `18.2k installs`,
`8.2s`. Counts sit dim next to their label (`hosts 418`). Right-align numbers in
tables; use tabular numerals.

**Bracket idiom.** Structure is expressed with brackets, borrowed from CLI output
and the reference sites: `[ modules ]` for nav, `[ domains ]` for section
headers, `[+] [!] [-] [*]` for log severity. This is the one piece of ornament
the brand allows.

**Emoji.** Never. Not in UI, not in docs, not in commit-style copy. Where a
pictogram is needed, use a Lucide glyph or a unicode box/block character.

**Verbs on controls.** Buttons are the verb alone: `run`, `install`, `drop`,
`write config`, `open console`. Destructive buttons name the cost:
`drop 418 rows`.

## Visual foundations

**Color.** One dark surface stack in warm charcoal (`--void #080706` →
`--ink-400 #4d443c`), one foreground ramp (`--paper-100 #f5efe8` → `--paper-500`),
one accent — **magenta `--mag-500 #ff3d8b`** — and four signal colors
(ok `#4ade5e`, warn `#ffb000`, err `#ff4d3d`, info `#4dc4ff`). Magenta is
functional: primary action, focus, active nav, selected row, status-bar mode.
If a screen shows more than four magenta pixels' worth of accent, something is
decorative and should be neutral. Signal colors mean state and nothing else —
never chart palettes, never category coding. A `[data-theme="paper"]` scope
inverts the ramp for print and long-form docs; it is the exception, not a
first-class theme.

**Type.** Monospace everywhere, two faces. **Martian Mono** (wide, technical) for
display and headings at −0.02em; **DM Mono** for body, code, labels and every
control. Fixed px steps (10 → 64), no fluid clamps, line-height 1.5 for prose and
1.7 for code. Prose caps at 76ch. Ligatures are off (`font-variant-ligatures:
none`) so `->` and `!=` read as typed. Minimum size in product UI is 11px, and
that only for meta and caps labels.

**Spacing.** 4px grid (`--sp-1` 2px → `--sp-10` 96px) with a character-cell metric
(`--cell-w` 8px, `--cell-h` 20px) for anything terminal-like. Controls are 24 /
32 / 40px tall with 12px horizontal padding. Panels pad 16px; table cells 8×12px.
Fixed widths for structure: 44px icon rail, 240px sidebar, 36px toolbar, 22px
status bar. Structure does not flex — content areas do.

**Backgrounds.** Flat color. No photography, no illustration, no gradients as
decoration. Two textures exist, both subtle and both optional:
`--texture-scanline` (1px lines every 3px, 3% white) on hero and auth surfaces,
and `--texture-grid` (8px hairline grid) behind diagrams. Nothing is full-bleed
imagery; the closest thing to a hero image is a `Terminal` block with real output.

**Borders.** 1px, always. Four weights by color, not thickness: hairline
(`--ink-600`), default (`--ink-500`), strong (`--ink-300`), accent (magenta).
Dashed borders mark drop targets and placeholders only. Regions are separated by
a single shared rule — never two adjacent borders and never a gap where a rule
would do.

**Corners.** `--radius: 0`. Every box, control, badge, tag, dot and toggle is
square. `--radius-pill` exists and is also `0`, so a consumer reaching for a pill
gets a rectangle.

**Shadows.** No blur anywhere. Depth is a single hard offset block:
`--shadow-hard: 4px 4px 0 var(--void)`, used only on things that float — dialogs,
popovers, `Panel raised`. Inner shadow is a 1px inset line, not a gradient. There
is no elevation scale; a thing either floats or it does not.

**Transparency & blur.** One use of alpha: the dialog scrim,
`rgba(8,7,6,0.72)`. No backdrop-filter, no frosted glass, no translucent panels —
a terminal does not blur. Disabled state drops color, not opacity.

**Cards.** There are none. `Panel` is the only container: flat surface, 1px
border, square corners, optional 36px header bar with an uppercase title and a
dim count. No shadow unless it floats, no accent left-border stripe, no rounded
corners, no hover lift.

**Motion.** Switched, not eased. Durations are 60ms (state), 120ms (fade), 200ms
(max); only color, background, border-color and opacity animate. Nothing slides,
scales, bounces or springs. The two authored animations are honest terminal
behaviours: `ds-blink` (1s `steps(2,end)` cursor and live indicators) and
`ds-marquee` (long single-line values). Prefer appearing instantly to animating
in.

**Hover.** Surface goes one step lighter (`--surface-hover`) and, for bordered
controls, the border goes one step stronger. Text-only elements gain
`--text-primary`. Links flip to `--mag-300` on an `--accent-wash` block. Hover
never moves, resizes, or shadows an element.

**Press.** Surface goes one step darker (`--surface-active`); primary buttons go
to `--accent-press`. No transform, no scale — nothing shrinks.

**Focus.** `outline: 2px solid var(--accent)` at 2px offset, on every focusable
element, always visible on keyboard focus. Inputs additionally turn their border
magenta. There is no glow and no ring shadow; focus is a hard rectangle.

**Selection.** Text selection inverts to a magenta block with void-black text.
Selected table rows take the `--mag-900` wash; selected nav items take the wash
plus a 2px magenta left border.

**Layout rules.** Fixed chrome, scrolling content: toolbar top, status bar
bottom, rail and sidebar pinned, one scroll region in the middle. Web pages are
1120px max, left-aligned, 24px gutters — nothing is centered except a lone auth
panel. Tables and lists are dense by default; whitespace goes between regions,
not inside rows.

**Imagery.** None shipped, and none needed: the brand's "photography" is real
output — log lines, tables, source code, ASCII meters. If a project must add
imagery, treat it as data: desaturated, high contrast, cool, no warm filters, no
people, no stock. Ask before adding any.

## Iconography

**Set.** [Lucide](https://lucide.dev) (ISC) at 1.5px stroke, **vendored into
`assets/icons/`** — 40 glyphs, the ones the kits use. `Icon` resolves that folder
from the compiled bundle’s own script path, so it works at any page depth; set
`window.PHOSPHOR_ICON_BASE` to relocate it, and it falls back to
`unpkg.com/lucide-static@0.544.0/icons/` if the bundle tag is missing.
**This set is a substitution** —
no icon set was supplied with the brief. Lucide was chosen because its uniform
stroke and square terminals sit well next to monospace type at 14–16px.

**How it works.** `<Icon name="terminal" />` renders the local SVG as a CSS
`mask-image` on a `currentColor` background, so glyphs inherit their parent's
color and never carry their own. Sizes: 16px in controls and nav, 14px in dense
rows and sidebars, 12px inside tags, 20px maximum. Never scale an icon above 20px
and never use one as an illustration.

**Unicode is a first-class icon system here** and often the better choice:

- box drawing `┌ ─ ┐ │ └ ┘ ├ └──` for TUI frames and trees
- blocks `█ ▓ ▒ ░` for ASCII meters (`Meter ascii`)
- markers `▸ ▾ ◆ ■ ×` for disclosure, carets, radios, dismiss
- bracketed severity `[+] [!] [-] [*]` for log lines and toasts

**Emoji:** never. **Colored icons:** never — color comes from the parent's state.
**Hand-drawn SVG:** never; if a glyph is missing from Lucide, use a unicode
character or plain type.

**Logo.** None exists. Wherever a mark would go, the word `phosphor` is set in
Martian Mono at the local heading size, lowercase, letter-spacing −0.02em (see
`thumbnail.html`, the console sidebar, the site header). If you have a real mark,
drop it in `assets/logo.svg` and swap those three places.

## Substitutions to confirm

1. **Fonts** — Martian Mono + DM Mono are loaded from Google Fonts because no
   font binaries were supplied. If the brand owns a face (Berkeley Mono, Iosevka,
   a licensed grotesque-mono), send the files: they go in `assets/fonts/` with
   real `@font-face` rules in `tokens/fonts.css`.
2. **Icons** — Lucide, vendored locally, as above. Add more with the same
   filename convention (`assets/icons/<lucide-name>.svg`).
3. **Accent** — magenta was chosen deliberately over the expected terminal green,
   which reads as pastiche. Green, amber and cyan all exist as signal colors and
   any of them can be promoted to accent by editing `--accent` alone.
