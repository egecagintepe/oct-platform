# OCT · Aesthetica

Use the Command Center for summaries, Explorer for dense records and Deep Lookup for a single task. Open **System → Design System** for live controls and the [reference directory](references/) for full pages.

## Structure

The 238px navigation rail owns destinations and identity. The sticky 68px header owns context, quick lookup and preferences. At 1050px the rail becomes a modal menu. At 760px paired sections stack. Content stops growing at 1560px. Keep horizontal scrolling inside the table wrapper.

Lead with one display heading and a short operational description. Put the primary action beside its inputs. Show the data directly below. Use a split only for related tasks such as a list and its detail. Reserve the engraved landscape for identity and the aggregate coverage strip. It has no data meaning. Distribution bars compare each count with the largest count, with absolute values printed alongside.

## Token map

The only visual constants file is [tokens.css](../../web/src/theme/tokens.css). Set data-theme on the document element. Both themes share geometry.

| Role | Variables | Use |
| --- | --- | --- |
| Surfaces | --bg-canvas, --bg-surface, --bg-surface-elevated | Page, reading plane, inset or hover |
| Glass | --bg-chrome-glass, --rim, --blur, --overlay-blur, --veil | Sticky header and dialog separation. Keep table surfaces opaque |
| Text | --text-primary, --text-secondary, --text-muted | Content, secondary controls, supporting details |
| Action | --accent-primary, --on-accent, --accent-hover, --accent-soft | Primary button, foreground, hover, selection |
| Identity | --panel, --espresso, --glow, --ink, --bronze | Espresso panel and engraved line work |
| Status | --status-{healthy,suspicious,malicious,context,unknown} and matching -bg | Pair with text and icon |
| Type | --display, --sans, --mono | Georgia headings, Segoe UI controls, Consolas evidence |
| Scale | --label, --caption, --compact, --body, --section, --value, --heading | 11, 12, 13, 14, 16, 18 and fluid 28–38px |
| Spacing | --space-1, -2, -3, -4, -6, -8, --gutter | 4, 8, 12, 16, 24, 32px and fluid outer inset |
| Shape | --radius-sm, --radius-md, --radius-lg | 6px details, 10px controls, 14px panels |
| Elevation | --shadow-sm, --shadow-md | Resting surfaces and overlays |
| Motion | --transition-fast, --enter, --ease, --rise | See [motion](MOTION_GUIDELINES.md) |

Mocha Light uses white reading surfaces on warm off-white. Obsidian Dark uses black canvas and charcoal espresso surfaces. The accent changes from dark coffee to light bronze. Always pair foreground and background tokens. Target 4.5:1 for normal text and 3:1 for large text and focus cues. Verify long hashes, localized labels, 200% zoom and narrow widths. Never infer a clean verdict from missing evidence.

## OCT identity

Use the OCT wordmark and the eight-part aperture in the rail, sign-in view and gallery. Keep the name uppercase in both languages. Use the same geometry for the favicon. The dashboard dial measures a selected category. In lookup, the iris only illustrates input focus. Use --dial-size and --lens-size to keep the two illustrations proportional to the surrounding controls.
