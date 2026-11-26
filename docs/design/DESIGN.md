# NVUTO-Auth & StratoID Unified Design Specification (`DESIGN.md`)

**Governing Decision:** `ADR-DI-001` (Dual-Surface UI Strategy)  
**Accessibility Floor:** WCAG 2.2 Level AA+ (minimum `4.5:1` normal text, `3:1` UI focus rings, `24x24` CSS px minimum hit targets, 100% keyboard operability)

## 1. Dual-Surface Architecture (`ADR-DI-001`)

1. **Standalone MIT Surface (`NVUTO-Auth` `/account`):** Zero-dependency vanilla HTML5, semantic CSS custom properties (`/account.css`), and strict ES2022 `/account.js`. Zero npm/bundler bloat, zero external CDNs, and strict CSP (`default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'`).
2. **Enterprise Console Surface (`StratoID/apps/web`):** Consumes `docs/design/tokens.css` (`atlas-design-system` semantic layer) paired with headless accessible primitives (Radix Primitives / React Aria).
3. **Post-Beta Comparator Adapter (`SRC-017` — Meta Astryx):** Retained behind semantic `--nvuto-*` / `--color-*` CSS token aliases so post-beta evaluation never couples application markup to vendor class names.

## 2. Anti-Dark-Pattern & Security UX Invariants

- **Zero Pre-Checked Consent:** Consent and factor-disable controls never render pre-selected (`checked`) states.
- **Memory-Only Credentials:** `/account.js` stores bearer tokens exclusively in tab-scoped JS closure variables — never `localStorage`, `sessionStorage`, or cookies.
- **Explicit Step-Up Framing:** Security-sensitive actions clearly indicate that current password plus enrolled TOTP/recovery factor is required.
