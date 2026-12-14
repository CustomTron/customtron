# Changelog

Changes to the files in this repository and to how customtron.com uses them. Dates are UTC.

## [1.1.0] — 2026-12-14

### `combine.js`
- Your Generation Private Key is read from a hidden prompt, from a file (`--client-privkey-file <path>`) or from standard input. It is never part of the command line, so it does not end up in shell history or in the process list.
- The old `--client-privkey <hex>` argument still works but prints a warning.
- Test suite added: `node test/combine.test.js` (14 tests).

### Order page on customtron.com
- The code-integrity check now covers all three key-handling files — `crypto.js`, `vanity-worker.js` and `noble-bundle.js` — against `CHECKSUMS.txt`.
- Key generation waits for the result and is blocked if any file differs. If GitHub cannot be reached, the page shows *Unverified* and does not block.
- The command shown for offline combining no longer puts the key on the command line.

### Site
- Analytics load only after you accept cookies; the free generator sends no pattern data to analytics.
- New page describing what is checked and what is not: https://customtron.com/customtron-security.html

### Documentation
- README: code-integrity and threat-model sections updated; `SECURITY.md` and this changelog added.

## 2026-12-09

- `vanity-worker.js` loads the elliptic-curve library from customtron.com (`noble-bundle.js`), with no third-party CDN; the site's Content Security Policy enforces this.
- All files in this repository re-synced with the live site and `CHECKSUMS.txt`.

## 2026-06-28

- `combine.js` published: offline split-key combination and verification, no dependencies, no network calls.
- `crypto.js`: keys are never written to browser storage.
- Order pages run no analytics and no session recording.
