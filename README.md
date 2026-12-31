# The Dossier

![Ascend Security](assets/logo.svg)

See what the internet knows about you. Free, open source.

**Version 1.0.1 (2026-12-30)** — published on Ascend Security: use it
in your browser at <https://ascendsecurity.co/dossier>, or download
the source zip (`ascend-dossier-1.0.1.zip`) from that page or from
<https://github.com/ascendsecurity/dossier>. Our code is MIT-licensed
(see `LICENSE`); footprint detection rules are adapted from Sherlock,
also MIT (see `NOTICE`).

Enter one email, username, or domain. You get a graded file in
chapters: breach archive, public avatar, GitHub, Keybase linked
identities, account footprint across 28 profile sites, domain
infrastructure (MX/SPF/DMARC, server IP, open ports, known
vulnerabilities), hidden subdomains from certificate records,
website security headers, the archive, and where to dig further.
A second tool on the page reads a photo's EXIF metadata (GPS,
device, timestamps).

Open `index.html` from disk or serve the folder with any static
file server:

```
python3 -m http.server
# then visit http://localhost:8000
```

## Read this first: it is not local-only

Unlike our PDF tool, The Dossier cannot work offline — it asks
public sources about what you typed. Plainly:

- Most chapters talk to their source **directly from your browser**,
  so that source sees your query and your IP address: XposedOrNot
  (breaches), GitHub, Keybase, Gravatar, Shodan InternetDB, crt.sh,
  the Wayback Machine, and Cloudflare DNS (Google Public DNS as
  fallback).
- Two chapters — account footprint and website security headers —
  cannot run from a page alone, so they go through a small **helper
  Worker**. By default that is Ascend Security's helper at
  ascendsecurity.co: your username/domain is sent there, the helper
  asks each site, and those sites see Cloudflare's address, not
  yours. Ascend stores nothing; the only state is brief in-memory
  rate-limit counts.
- The photo EXIF check **is** local. The photo never uploads.
- Recent checks (query + grade, max 5) are kept in your browser's
  local storage only, with a Clear button.

Don't want Ascend's helper involved? Edit `config.js`:

- Point `DOSSIER_HELPER` at your own deployment of
  `worker/dossier-worker.js` (a single Cloudflare Worker file, no
  bindings, no secrets, no storage), and add your origin to the
  `connect-src` list in `index.html`.
- Or set it to `""`. Those two chapters then report **unknown** and
  the grade is capped or withheld — the tool never guesses.

## Accuracy rules

These are the point of the tool, and they are tested:

- A failed, blocked, or malformed check is **unknown**. It is never
  reported as missing, clean, or not found.
- Unknowns cap the score by weighted coverage. Peripheral sources
  (archive, certificate records) weigh little, so their timeout
  caps a secure domain at 89, not a C. Half-confirmed caps at 74;
  under half confirmed, or a domain that does not exist, there is
  **no grade at all**. Deductions and cap reasons are listed under
  the grade.
- Bot walls, login walls, soft-404s, and generic error pages are
  "could not confirm", not answers.
- Same handle does not mean same person. Footprint results say so.
- DMARC report addresses (`rua`/`ruf`) are masked, never shown.
- GitHub and Keybase are checked directly and never double-counted
  in the footprint chapter.
- A clean result isn't a guarantee.

Only check yourself, your business, or someone who asked. Public
data only: no private data, no breach passwords, no facial
recognition.

## Honest limits

- Footprint covers 28 profile sites (Imgur currently unavailable and
  reports unknown). The full Sherlock scanner checks 400+ sites but
  needs a computer and some technical knowledge to install.
- Some sites block automated checks from some networks; those
  chapters will honestly say unknown.
- Header checks read `https://domain/` and follow validated https
  redirects. A site that answers the helper differently than a real
  browser can produce an unknown or a misleading header list.
- EXIF reading is JPEG-only and partial results are labelled
  partial. Non-JPEG says "not checked", never "clean".
- Footprint probes follow redirects and validate the final URL
  (https, public hostname); intermediate hops are not pinned.
  The headers check validates every hop.
- The helper is rate-limited (30 requests/minute/IP, best-effort).
  Heavy use of Ascend's copy may get slowed down; self-host if you
  need volume.

## Hosting it for other people

Serve these headers too (the page's meta CSP cannot set them):
`Content-Security-Policy: frame-ancestors 'none'`,
`Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`.
If you run your own helper, it answers with
`Access-Control-Allow-Origin: *` on purpose: it is a GET-only,
allowlisted, rate-limited public lookup with no credentials and
nothing stored.

## Layout

- `index.html`, `styles.css`, `config.js` — the page
- `src/dossier.js` — all client logic, no dependencies, no build step
- `worker/dossier-worker.js` — the helper (Cloudflare Worker)
- `tests/run.mjs` — browser tests (needs `playwright-core` + Chromium)
- `assets/logo.svg` — Ascend mark (not MIT; see `NOTICE`)

Forking it under your own name? Replace the logo, the ASCEND brand
bar, and the consultation call-to-action at the end of the report
(`src/dossier.js`) — those are Ascend's, not part of the MIT grant.
