# Component catalog

Live examples run in Gallery in [Studio.tsx](../../web/src/components/Studio.tsx). The surrounding shell supplies real navigation, settings, palette and session controls.

| Primitive | Contract | Example |
| --- | --- | --- |
| SentinelLogo | size in pixels, inherits currentColor | Login and rail |
| Ridge | Decorative memoized SVG inside .hero, hidden from assistive technology | Command Center |
| Button | Native button props and primary boolean. Give non-submit actions inside forms type="button" | Lookup |
| .icon | Native button with accessible name and Lucide glyph | Theme switch |
| .input, .select, .textarea, .file | Native form controls with visible label or accessible name. Use .mono for evidence | Explorer, Detection, Logs |
| .stack, .row, .between | Vertical rhythm, wrapping actions, opposing actions | Investigations |
| .split, .facts | Paired panes or adaptive summary | Watchlists, Maintenance |
| .card | Reading surface. Group a complete task or record set | Feed Center |
| DataTable | Direct thead and tbody children. Handles horizontal overflow and empty bodies. Supply a contextual empty row if appropriate | Admin |
| StatusBadge | Pass state unchanged. Unknown strings retain their label and get a neutral icon | Sources |
| Distribution | counts as a string to number record. Native meters and printed values | Coverage |
| Modal | title, close callback and children. Native dialog provides focus containment, Escape and focus restoration | Settings |
| Toast | Children and optional error flag. Owner controls expiry and tracks request outcome | Gallery and App |
| .notice, .danger, .note | Inline waiting, persistent error, notebook text. Announce dynamic errors with role="alert" | Login and investigation |
| .finder and palette | Ctrl/Cmd+K, Tab through destinations, Enter submits an indicator, Escape closes | App |

Avoid interpolating user-controlled status into CSS. Extend the explicit mapping in StatusBadge. Keep raw and defanged copy actions distinct and label both. Use the existing API client and keep token previews out of screenshots.
