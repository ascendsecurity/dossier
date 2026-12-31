# Changelog

## 1.0.1 — 2026-12-30

Grading fix. The old coverage-weighted cap let slow sources
(certificate records, the archive, footprint sites) drag a domain
with every security check set down to a C. Now unknowns cap by
weighted coverage (peripheral timeouts cap at 89, half-confirmed
at 74, under half is no grade), and deductions and cap reasons
are listed under the grade.
SPF `~all` (softfail) now deducts 5, matching the public API.

## 1.0.0 — 2026-12-30

First open-source release. This is the same Dossier that runs at
ascendsecurity.co/dossier, packaged so anyone can download, read,
and self-host it.

- Page: email / username / domain exposure check in graded chapters,
  plus a local photo EXIF check. No dependencies, no build step.
- Helper Worker source included (`worker/dossier-worker.js`) for the
  footprint and security-headers chapters. `config.js` points at
  Ascend's public helper by default, your own if you deploy one, or
  `""` to turn those chapters off (unknown, grade capped).
- Helper answers now carry `Access-Control-Allow-Origin: *` so
  downloaded copies can use it cross-origin. GET-only, allowlisted,
  rate-limited, nothing stored.
- Accuracy behaviour carried over unchanged from the live tool:
  unknown never clear, coverage-weighted score cap, no grade when
  nothing could be confirmed, same-handle warning, DMARC report
  addresses masked, Sherlock rules credited (MIT).
