# OCT frontend contract

Every agent changing web UI must follow [the design system](docs/design/DESIGN_SYSTEM.md), [component catalog](docs/design/COMPONENT_CATALOG.md), [motion guidelines](docs/design/MOTION_GUIDELINES.md) and [handoff](docs/design/AI_DESIGN_HANDOFF.md).

- Keep visual values in web/src/theme/tokens.css and reusable rules in global.css. Do not introduce feature stylesheets, inline styles, literal colors in components, remote fonts or duplicated component variants.
- Reuse the shared React components. Add an interactive example in Gallery and update the catalog for every new primitive or state.
- Preserve navigation, authorization, data semantics, keyboard access, visible focus, readable contrast and reduced motion. Never use decoration to imply a live reading.
- Test both themes at desktop and mobile widths. Run the design check, typecheck, production build and browser walkthrough documented in the handoff. Inspect the affected screenshots and commit intentional reference changes alongside the implementation.
- Use OCT for the product name. Keep Turkish as the default frontend locale and maintain the English option. Localize presentation only. Preserve API field names, enum values and raw evidence.
