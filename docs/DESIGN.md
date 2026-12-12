# DESIGN.md — Agent Access Control console

The design system used by the web console (`src/bin/dashboard3d.html`, served on `/`)
and the classic view (`src/bin/dashboard.html`, served on `/classic`).

Starting point: the Linear `DESIGN.md` from
[VoltAgent/awesome-design-md](https://github.com/VoltAgent/awesome-design-md) — near-black
canvas, surface ladder, hairline borders, a single lavender accent. Adapted for a security
console: semantic colours (allow / deny / approval) are kept, muted, because they carry
meaning here.

**Rule:** any new UI uses these tokens. Do not invent colours.

## 1. Colours

### Surfaces (dark → light)

| Token | Hex | Use |
|---|---|---|
| `--canvas` | `#010102` | Page background, 3D scene background, `<pre>` blocks |
| `--s1` | `#0f1011` | Cards, inputs |
| `--s2` | `#141516` | Pills, role tags |
| `--s3` | `#18191a` | Selected segment, hover fills |
| `--s4` | `#191a1b` | Reserved (lifted tiles) |

### Borders (hairlines)

| Token | Hex | Use |
|---|---|---|
| `--hair` | `#23252a` | Default border, separators, grid |
| `--hair2` | `#34343a` | Hover border, 3D block edges |
| `--hair3` | `#3e3e44` | Strong hover |

### Text

| Token | Hex | Use |
|---|---|---|
| `--ink` | `#f7f8f8` | Primary text, titles |
| `--ink2` | `#d0d6e0` | Body values |
| `--ink3` | `#8a8f98` | Labels, captions, eyebrows |
| `--ink4` | `#62666d` | Timestamps, rule ids, empty states |

### Accent (one only)

| Token | Hex | Use |
|---|---|---|
| `--primary` | `#5e6ad2` | Primary button, focus ring, gateway enclosure, Auth stage |
| `--primary-h` | `#828fff` | Hover, request packet in flight, request counter |

### Semantic (security meaning — never decorative)

| Token | Hex | Meaning |
|---|---|---|
| `--ok` | `#27a644` | Allow, execution success, gateway online, authenticated |
| `--bad` | `#e5484d` | Deny, unauthenticated, execution failure, offline |
| `--warn` | `#d6a03a` | RequireApproval (human gate) |

Tinted fills use the same hue at low alpha: background `0.08`, border `0.35`
(e.g. `rgba(39,166,68,.08)` / `rgba(39,166,68,.35)`).

## 2. Typography

- **Sans:** `"SF Pro Display", -apple-system, "Segoe UI Variable", "Segoe UI", Inter, Roboto, sans-serif`
- **Mono:** `"SF Mono", ui-monospace, "Cascadia Code", Consolas, monospace` — tokens, ids,
  JSON, tool/operation names, timestamps.
- No web fonts are downloaded (system stack only; the console must not depend on a font CDN).

| Role | Size | Weight | Notes |
|---|---|---|---|
| Brand | 14px | 600 | letter-spacing −0.2px |
| Eyebrow (card title) | 12px | 500 | UPPERCASE, letter-spacing 0.4px, `--ink3` |
| Body | 14px | 400 | |
| Labels | 12px | 400 | `--ink3` |
| Metric value | 22px | 600 | letter-spacing −0.6px, tabular numbers |
| Mono | 11.5–13px | 400 | |

## 3. Shape and spacing

- Radius: `--r-sm 6px` (segments, small buttons) · `--r-md 8px` (inputs, buttons) ·
  `--r-lg 12px` (cards) · `999px` (pills, badges, chips).
- Spacing scale: 4 · 8 · 12 · 16 · 24 px. Card padding 16px; gap between cards 12px;
  screen margin 16px.
- Top nav: 56px high, translucent canvas with `backdrop-filter: blur(12px)` and a hairline bottom border.
- Cards: `rgba(15,16,17,.86)` + hairline border + blur, so the 3D scene stays visible behind them.
- No drop shadows: hierarchy comes from the surface ladder and borders.

## 4. Components

| Component | Rule |
|---|---|
| Primary button | `--primary` fill, white text, 8px radius; hover `--primary-h`; disabled = 60% opacity |
| Segmented control | Canvas track, selected segment `--s3` + inset `--hair2` ring; coloured dot = semantic of the agent (`--warn` = delegated agent) |
| Chip (scenario) | `--s1`, hairline, pill radius |
| Input | `--s1`, hairline, mono text; focus = `--primary` border + 3px ring at 22% alpha |
| Secret input (token) | `type=password`, explicit "voir/masquer" button, `autocomplete=off` |
| Danger button (revoke) | Transparent, `--bad` text, `--bad` border at 50%; hover fills `--bad` at 10%. Reserved for irreversible actions |
| Revocation list | Same rows as the audit feed; status always `--bad` "révoqué" |
| Ghost button (secondary) | Transparent, `--hair2` border, `--ink2` text; hover `--s2` fill. For non-destructive secondary actions (rotation, reload, "use this token") |
| Button pair | 2-column grid, 8px gap: primary action left, ghost right (Émettre / Rotation) |
| Issued-token block | `--s1` panel, hairline, 8px radius; key/value list; the token is shown truncated (12 chars + "…"), never in full, never stored by the page |
| Broker list / policy history | Same rows as the audit feed; status `--ok` (parent credential id, or first 8 chars of the file SHA-256) |
| Switch | 32×18 track, `--hair2` off, `--primary` on |
| Badge (decision) | Pill with a leading dot in `currentColor`; tinted by semantic colour |
| Metric grid | 3 columns separated by 1px hairline gaps; value coloured by semantic |
| Distribution bar | 4px, segments allow / approval / deny / auth-refused |
| Countdown (token expiry) | mono, tabular numbers; `--ink2` normally, `--warn` under 60 s, `--bad` + "expiré" once past the deadline |
| Audit row | mono, timestamp `--ink4`, status coloured; new rows flash `--primary` at 18% |

## 5. 3D scene (Three.js)

- Background = `--canvas`, fog from 40 to 95 units.
- Floor: grid in `--hair` / `--hair2` at 55% opacity, plus a faint lavender glow under the gateway.
- Gateway enclosure: lavender glass slab (3.5% fill, 35% edge).
- Blocks: `--s2` body, `--hair2` edges. Entry points carry a coloured edge: agent and Auth
  `--primary-h`, tools `--ok`, policy.json `--warn`.
- Human principal node (below the agent, dashed link): `--hair2` when the agent acts for itself;
  `--warn` edge + glow and the user's name as label when the last request was delegated
  (the warn hue marks "authority borrowed from a human").
- Stage state after a request: pass = `--ok`, stop = `--bad` (+ impact ring), pending =
  `--warn`, not reached = `--hair` at 45% opacity.
- Labels: HTML (CSS2D), `--s1` at 88%, `--hair2` border; odd stages are lifted so labels
  never overlap.
- The scene is centred in the free space between the side panels (projection view offset),
  never behind them.

## 6. Accessibility and behaviour

- Visible focus ring everywhere (`:focus-visible` → 2px `--primary`).
- Colour is never the only signal: every state also has a text label.
- `prefers-reduced-motion` disables transitions and animations.
- All dynamic text is HTML-escaped before insertion (audit fields can contain attacker input).
- Below 1100px wide the right column is hidden; the 3D view re-fits itself.
