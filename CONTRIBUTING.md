# Contributing

Small, sharp fixes welcome. The rules that matter here:

- **Unknown stays unknown.** Any new check must fail as "could not
  confirm", never as missing/clean/not found, and must count toward
  the coverage cap.
- **No new data collection.** No analytics, no storage, no keys in
  the page or the Worker. New external sources must be disclosed in
  the page's "Read more" text, the README, and the CSP `connect-src`
  list in the same change.
- **Helper stays allowlist-only.** It must never fetch an arbitrary
  URL supplied by a caller.
- Plain language in the UI. Chapters stay collapsed; the report must
  never overwhelm.
- Run the tests before sending: `npm install`, then
  `CHROME=/path/to/chrome npm test` (playwright-core drives your
  installed Chromium; it does not download one)
  a change, and say what you checked.

Only test against yourself, your own domain, or public test accounts
like `octocat`.
