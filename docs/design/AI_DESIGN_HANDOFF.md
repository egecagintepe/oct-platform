# Adding a OCT screen

1. Read [the system](DESIGN_SYSTEM.md), [catalog](COMPONENT_CATALOG.md) and [motion rules](MOTION_GUIDELINES.md). Compare both theme references for the closest task.
2. Add a typed feature view under web/src/features. Register TabKey, navItems and main rendering in App. Check the index boundaries in group and the section label positions. Keep the browser test page list in the same order.
3. Start with a stack, heading, task controls and results. Reuse shared components and existing permission gates. Include loading, empty, error, disabled and long-value states. Preserve server verdicts and attribution.
4. For a missing primitive, define semantic tokens for both themes, add a shared component and global rule, then demonstrate it in Gallery. Avoid page-specific overrides.
5. Run the checks below. Compare images and review the diff before committing. Keep unrelated lockfiles, compiler state and backend changes out of UI commits.

## Example

```tsx
<section className="stack">
  <h2>Evidence review</h2>
  <form className="card row" onSubmit={onSearch}>
    <input className="input mono" aria-label="Indicator" name="indicator" />
    <Button primary type="submit" disabled={busy}>Search</Button>
  </form>
  {error && <p role="alert" className="danger">{error}</p>}
</section>
```

## Verification

From web, run npm ci, npm run typecheck and npm run build. Start npm run dev -- --port 5328 --strictPort. From the repository root in another terminal run the following.

```sh
python docs/design/check.py
python docs/design/reference.py
```

The second script requires Python Playwright and its Chromium browser. CHROMIUM optionally points to a compatible executable. All /api/v1 requests are intercepted in the browser with synthetic records. Do not replace these with production data. This tests UI behavior independently of authentication, storage and server-side authorization.

The walkthrough writes 1440 × 1000 desktop references with full content height for pages and viewport captures for dialogs. It repeats navigation at 390 × 844, checks horizontal overflow, exercises forms, errors, keyboard lookup, settings, menu and logout, and checks rendering after motion resumes. Review both [Mocha Light](references/mocha-light/) and [Obsidian Dark](references/obsidian-dark/). Treat these as visual baselines. There is no automated pixel comparison.

## Turkish interface

OCT opens in Turkish. The language switch on sign-in or in Ayarlar writes oct.language in browser storage. The authenticated settings action also saves the language through the existing preferences endpoint. The browser preference determines the initial rendering even if the server supplies its English default.

Use the existing i18next keys for navigation and common actions. Add static English source strings and Turkish equivalents to web/src/i18n/tr.ts and call copy during rendering. Preserve raw user content, indicators, evidence, technical identifiers, service errors and API values. Use document.documentElement.lang for dates and number formatting. Check dotted and dotless I in search and uppercase labels. Gallery is under Sistem → Tasarım Sistemi. Refresh the Turkish references after visual changes.
