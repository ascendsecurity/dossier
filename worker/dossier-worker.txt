// ============================================================
// Ascend Dossier helper (Cloudflare Worker: ascend-dossier-api)
// ------------------------------------------------------------
// WHAT IT DOES
//   ?kind=username&u=<name>  -> does this handle exist on each site?
//   ?kind=headers&d=<domain> -> which security headers does a site send?
//   (header values are returned so the page can validate them,
//    including CSP frame-ancestors; presence alone is not "set")
// FOOTPRINT RULES
//   Site list + detection rules adapted from Sherlock
//   (github.com/sherlock-project/sherlock), MIT licence.
//   Each site is judged the way Sherlock judges it: HTTP status,
//   an error message in the page, or a redirect target.
//   GitHub and Keybase are NOT probed here: the page checks them
//   directly from the browser, so they are never counted twice.
//   Imgur is listed but disabled (exists:null): its check needed a
//   borrowed API key, which was dropped rather than reused.
//   Blocked / rate-limited / bot-wall / login-wall / home-page /
//   soft-404 answers return exists:null ("could not confirm"),
//   never a guess. Generic error markers (e.g. "Something went
//   wrong") also return unknown instead of "not found".
//   A handle a site cannot accept returns
//   exists:"not_applicable" (plus not_applicable:true).
//   Response bodies are streamed with a hard byte cap.
//   The full Sherlock scanner checks 400+ sites; it needs a
//   computer and some technical knowledge to install.
// PRIVACY
//   Nothing is stored or logged by us. Request in, answer out.
//   The only state is a transient in-memory rate-limit timestamp
//   list per IP, which expires after a minute.
// SAFETY
//   Allowlist only. It will never fetch an arbitrary URL, so it
//   cannot be used as an open proxy. Inputs are regex-validated.
//   The headers check follows redirects manually (max 5 hops) and
//   validates every hop: https only, public hostname only (no IP
//   literals, localhost, or private suffixes), no credentials,
//   port 443 only. Note: hostname checks are syntactic; DNS
//   rebinding cannot be pinned through fetch, so this relies on
//   Cloudflare refusing private-address fetches as a backstop.
// TO DEPLOY YOUR OWN
//   Cloudflare dashboard -> Workers & Pages -> Create -> paste this
//   file -> Deploy, then route it (e.g. your-domain.example/api/*)
//   and set DOSSIER_HELPER in the page's config.js to your origin
//   (also add that origin to connect-src in index.html).
//   Ascend's copy: Worker ascend-dossier-api, route
//   ascendsecurity.co/api/* (dashboard -> Edit code -> paste -> Deploy).
// CORS
//   Responses carry Access-Control-Allow-Origin: * so downloaded /
//   self-hosted copies of the page can use a helper cross-origin.
//   This is a GET-only, allowlisted, rate-limited public lookup with
//   no credentials and nothing stored; there is no per-user data for
//   a cross-origin caller to read.
// ============================================================
const SITES = [
  {"name": "TikTok", "url": "https://www.tiktok.com/@{}", "probe": "https://www.tiktok.com/@{}", "type": "message", "msg": ["\"statusCode\":10221", "Govt. of India decided to block 59 apps"], "regex": null, "errorUrl": null, "genericMsg": ["Govt. of India decided to block 59 apps"]},
  {"name": "Pinterest", "url": "https://www.pinterest.com/{}/", "probe": "https://www.pinterest.com/oembed.json?url=https://www.pinterest.com/{}/", "type": "status_code", "msg": null, "regex": null, "errorUrl": "https://www.pinterest.com/", "expect": "json"},
  {"name": "YouTube", "url": "https://www.youtube.com/@{}", "probe": "https://www.youtube.com/@{}", "type": "status_code", "msg": null, "regex": null, "errorUrl": null},
  {"name": "Medium", "url": "https://medium.com/@{}", "probe": "https://medium.com/feed/@{}", "type": "message", "msg": "<body", "regex": null, "errorUrl": null, "expect": "xml", "genericMsg": ["<body"]},
  {"name": "SoundCloud", "url": "https://soundcloud.com/{}", "probe": "https://soundcloud.com/{}", "type": "status_code", "msg": null, "regex": null, "errorUrl": null},
  {"name": "Vimeo", "url": "https://vimeo.com/{}", "probe": "https://vimeo.com/{}", "type": "status_code", "msg": null, "regex": null, "errorUrl": null},
  {"name": "Flickr", "url": "https://www.flickr.com/people/{}", "probe": "https://www.flickr.com/people/{}", "type": "status_code", "msg": null, "regex": null, "errorUrl": null},
  {"name": "About.me", "url": "https://about.me/{}", "probe": "https://about.me/{}", "type": "status_code", "msg": null, "regex": null, "errorUrl": null},
  {"name": "Patreon", "url": "https://www.patreon.com/{}", "probe": "https://www.patreon.com/{}", "type": "status_code", "msg": null, "regex": null, "errorUrl": null},
  {"name": "Substack", "url": "https://{}.substack.com/", "probe": "https://{}.substack.com/", "type": "status_code", "msg": null, "regex": "^[a-zA-Z0-9][a-zA-Z0-9_-]{1,60}$", "errorUrl": null},
  {"name": "Telegram", "url": "https://t.me/{}", "probe": "https://t.me/{}", "type": "message", "msg": ["<title>Telegram Messenger</title>", "If you have <strong>Telegram</strong>, you can contact <a class=\"tgme_username_link\" href=\"tg://resolve?domain="], "regex": "^[a-zA-Z0-9_]{3,32}[^_]$", "errorUrl": null, "genericMsg": ["<title>Telegram Messenger</title>"]},
  {"name": "Bandcamp", "url": "https://www.bandcamp.com/{}", "probe": "https://www.bandcamp.com/{}", "type": "status_code", "msg": null, "regex": null, "errorUrl": null},
  {"name": "Dribbble", "url": "https://dribbble.com/{}", "probe": "https://dribbble.com/{}", "type": "message", "msg": "Whoops, that page is gone.", "regex": "^[a-zA-Z][a-zA-Z0-9_-]*$", "errorUrl": null},
  {"name": "HackerNews", "url": "https://news.ycombinator.com/user?id={}", "probe": "https://news.ycombinator.com/user?id={}", "type": "message", "msg": ["No such user.", "Sorry."], "regex": null, "errorUrl": null, "genericMsg": ["Sorry."]},
  {"name": "Roblox", "url": "https://www.roblox.com/user.aspx?username={}", "probe": "https://www.roblox.com/user.aspx?username={}", "type": "status_code", "msg": null, "regex": null, "errorUrl": null},
  {"name": "Bluesky", "url": "https://bsky.app/profile/{}.bsky.social", "probe": "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={}.bsky.social", "type": "status_code", "msg": null, "regex": null, "errorUrl": null, "expect": "json"},
  {"name": "Steam Community (User)", "url": "https://steamcommunity.com/id/{}/", "probe": "https://steamcommunity.com/id/{}/", "type": "message", "msg": "The specified profile could not be found", "regex": null, "errorUrl": null},
  {"name": "Blogger", "url": "https://{}.blogspot.com", "probe": "https://{}.blogspot.com", "type": "status_code", "msg": null, "regex": "^[a-zA-Z][a-zA-Z0-9_-]*$", "errorUrl": null},
  {"name": "Wattpad", "url": "https://www.wattpad.com/user/{}", "probe": "https://www.wattpad.com/api/v3/users/{}/", "type": "status_code", "msg": null, "regex": null, "errorUrl": null, "expect": "json"},
  {"name": "Imgur", "url": "https://imgur.com/user/{}", "probe": "https://imgur.com/user/{}", "type": "status_code", "msg": null, "regex": null, "errorUrl": null, "disabled": true},
  {"name": "Giphy", "url": "https://giphy.com/{}", "probe": "https://giphy.com/{}", "type": "message", "msg": "<title> GIFs - Find &amp; Share on GIPHY</title>", "regex": null, "errorUrl": null},
  {"name": "Tenor", "url": "https://tenor.com/users/{}", "probe": "https://tenor.com/users/{}", "type": "status_code", "msg": null, "regex": "^[A-Za-z0-9_]{2,32}$", "errorUrl": null},
  {"name": "Freelancer", "url": "https://www.freelancer.com/u/{}", "probe": "https://www.freelancer.com/api/users/0.1/users?usernames%5B%5D={}&compact=true", "type": "message", "msg": "\"users\":{}", "regex": null, "errorUrl": null, "expect": "json"},
  {"name": "Codewars", "url": "https://www.codewars.com/users/{}", "probe": "https://www.codewars.com/users/{}", "type": "status_code", "msg": null, "regex": null, "errorUrl": null},
  {"name": "HackerRank", "url": "https://hackerrank.com/{}", "probe": "https://hackerrank.com/{}", "type": "message", "msg": "Something went wrong", "regex": "^[^.]*?$", "errorUrl": null, "genericMsg": ["Something went wrong"]},
  {"name": "Docker Hub", "url": "https://hub.docker.com/u/{}/", "probe": "https://hub.docker.com/v2/users/{}/", "type": "status_code", "msg": null, "regex": null, "errorUrl": null, "expect": "json"},
  {"name": "MyAnimeList", "url": "https://myanimelist.net/profile/{}", "probe": "https://myanimelist.net/profile/{}", "type": "status_code", "msg": null, "regex": null, "errorUrl": null},
  {"name": "GitLab", "url": "https://gitlab.com/{}", "probe": "https://gitlab.com/api/v4/users?username={}", "type": "message", "msg": "[]", "regex": null, "errorUrl": null, "expect": "json"}
];
const json = (o, s = 200, extraHeaders = {}) => new Response(JSON.stringify(o), {
  status: s,
  headers: { "content-type": "application/json", "cache-control": "no-store",
    "x-content-type-options": "nosniff", "content-security-policy": "default-src 'none'",
    "referrer-policy": "no-referrer",
    "access-control-allow-origin": "*", ...extraHeaders }
});
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";
const BODY_CAP = 400000; // bytes; streamed, never buffered whole

// Stream a response body up to BODY_CAP bytes, then cancel the rest.
async function readCapped(r, cap = BODY_CAP) {
  if (!r.body) return "";
  const reader = r.body.getReader();
  const decoder = new TextDecoder();
  let out = "", total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > cap) {
        const keep = value.byteLength - (total - cap);
        if (keep > 0) out += decoder.decode(value.subarray(0, keep), { stream: true });
        try { await reader.cancel(); } catch {}
        break;
      }
      out += decoder.decode(value, { stream: true });
    }
  } catch { /* aborted/timed out mid-body: judge on what arrived */ }
  out += decoder.decode();
  return out;
}
async function cancelBody(r) { try { if (r.body) await r.body.cancel(); } catch {} }

// Phrases that mean "a wall answered, not the profile". Bare
// "log in" / "sign in" are deliberately absent: they appear in the
// navigation of plenty of real profile pages.
const BOTWALL_MARKERS = [
  "verify you are human", "are you a robot", "checking your browser",
  "just a moment...", "attention required", "enable javascript and cookies",
  "unusual traffic", "bot detection", "captcha", "access denied",
  "please log in to continue", "log in to continue", "sign in to continue",
  "you must be logged in", "login required", "too many requests",
  "rate limit exceeded", "temporarily blocked", "request blocked",
];
// Generic not-found wording on a 200 page is a soft-404: it proves
// neither absence (could be a wall/home page) nor presence.
const SOFT404_MARKERS = [
  "page not found", "404 not found", "this page doesn't exist",
  "this page does not exist", "account doesn't exist", "user not found",
  "profile not found", "sorry, this page isn't available",
  "the page you requested was not found",
];
const LOGIN_PATH = /\/(login|signin|sign-in|auth|challenge|captcha|checkpoint|blocked|verify)(\/|$)/i;

function isPublicHostname(h) {
  if (!h || h.length > 253) return false;
  const host = h.toLowerCase().replace(/\.$/, "");
  if (host === "localhost" || host.endsWith(".localhost")) return false;
  if (/\.(internal|local|lan|home|corp|intranet|invalid|test|example)$/.test(host)) return false;
  if (host.includes(":") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return false; // no IP literals
  const labels = host.split(".");
  if (labels.length < 2) return false;
  if (!/^(?:[a-z]{2,}|xn--[a-z0-9-]{2,})$/.test(labels[labels.length - 1])) return false;
  return labels.every(l => l.length >= 1 && l.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(l));
}

async function probe(site, u) {
  const link = site.url.replace("{}", encodeURIComponent(u));
  if (site.regex && !(new RegExp(site.regex)).test(u))
    return { name: site.name, link, status: 0, exists: "not_applicable", not_applicable: true };
  if (site.disabled)
    return { name: site.name, link, status: 0, exists: null, reason: "unavailable" };
  const unknown = (status, reason) => ({ name: site.name, link, status, exists: null, reason });
  try {
    const probeUrl = site.probe.replace("{}", encodeURIComponent(u));
    const r = await fetch(probeUrl, {
      method: "GET", redirect: "follow",
      headers: { "user-agent": UA, "accept-language": "en-US,en;q=0.9" },
      signal: AbortSignal.timeout(7000),
    });
    const body = await readCapped(r);
    const lower = body.toLowerCase();
    // Final-URL walls: login/challenge pages and insecure or
    // non-public redirect targets are unknown, never found/not-found.
    let final = null;
    try { final = new URL(r.url || probeUrl); } catch {}
    if (!final || final.protocol !== "https:" || !isPublicHostname(final.hostname))
      return unknown(r.status, "bad_redirect");
    if (LOGIN_PATH.test(final.pathname)) return unknown(r.status, "login_wall");
    if (BOTWALL_MARKERS.some(m => lower.includes(m))) return unknown(r.status, "botwall");
    // Bot walls / rate limits / login-required are unknown.
    if (r.status === 401 || r.status === 403 || r.status === 429 || r.status >= 500)
      return unknown(r.status, "http_" + r.status);
    const msgs = site.msg ? (Array.isArray(site.msg) ? site.msg : [site.msg]) : [];
    const generic = new Set(site.genericMsg || []);
    // Site-specific not-found marker beats generic soft-404 wording.
    if (msgs.some(m => !generic.has(m) && body.includes(m)))
      return { name: site.name, link, status: r.status, exists: false };
    if (msgs.some(m => generic.has(m) && body.includes(m)))
      return unknown(r.status, "generic_marker");
    if (r.status === 404 || r.status === 410)
      return { name: site.name, link, status: r.status, exists: false };
    if (r.status < 200 || r.status >= 300) return unknown(r.status, "http_" + r.status);
    // From here: a 2xx answer. It still has to look like the profile.
    if (SOFT404_MARKERS.some(m => lower.includes(m)))
      return unknown(r.status, "soft404");
    let probePath = "/";
    try { probePath = new URL(probeUrl).pathname; } catch {}
    const finalPath = final.pathname.replace(/\/$/, "") || "/";
    const homeLike = finalPath === "/" || finalPath === "/home" ||
      finalPath === "/index" || finalPath === "/error";
    // Redirected to a home page = soft-404, unless the profile IS the
    // root (Substack/Blogger) or a per-user subdomain (Bandcamp).
    if (homeLike && probePath !== "/" &&
        !final.hostname.startsWith(u.toLowerCase() + "."))
      return unknown(r.status, "home_redirect");
    if (site.expect === "json") {
      let parsed;
      try { parsed = JSON.parse(body); } catch { return unknown(r.status, "unexpected_response"); }
      if (Array.isArray(parsed) && parsed.length === 0)
        return { name: site.name, link, status: r.status, exists: false };
      if (parsed && typeof parsed === "object" && "users" in parsed &&
          parsed.users && typeof parsed.users === "object" &&
          Object.keys(parsed.users).length === 0)
        return { name: site.name, link, status: r.status, exists: false };
    }
    if (site.expect === "xml" &&
        !/^\s*(<\?xml|<rss|<feed)/i.test(body))
      return unknown(r.status, "unexpected_response");
    let exists = null;
    if (site.type === "status_code") exists = true;
    else if (site.type === "message") exists = true; // no error marker present
    else if (site.type === "response_url")
      exists = final.href.replace(/\/$/, "") !== (site.errorUrl || "").replace(/\/$/, "");
    return { name: site.name, link, status: r.status, exists };
  } catch { return unknown(0, "fetch_failed"); }
}

// Best-effort per-isolate rate limit: 30 requests/minute/IP.
// Entries expire; the map is swept of expired entries and, if still
// oversized, oldest entries are evicted — never cleared wholesale
// (a clear-all would reset every limit at once).
const hits = new Map(); // ip -> [timestamps], oldest first
let lastSweep = 0;
function sweepHits(now) {
  for (const [ip, list] of hits) {
    const fresh = list.filter(t => now - t < 60000);
    if (fresh.length) hits.set(ip, fresh); else hits.delete(ip);
  }
  if (hits.size > 10000) {
    const byOldest = [...hits.entries()].sort((a, b) => a[1][0] - b[1][0]);
    for (const [ip] of byOldest.slice(0, hits.size - 9000)) hits.delete(ip);
  }
}
function rateCheck(request) {
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const now = Date.now();
  if (now - lastSweep > 60000 || hits.size > 5000) { sweepHits(now); lastSweep = now; }
  const list = (hits.get(ip) || []).filter(t => now - t < 60000);
  if (list.length >= 30) {
    hits.set(ip, list); // blocked requests do not extend the window
    const retryAfter = Math.max(1, Math.ceil((list[0] + 60000 - now) / 1000));
    return { limited: true, retryAfter };
  }
  list.push(now); hits.set(ip, list);
  return { limited: false };
}

async function handleHeaders(d) {
  const WANT = ["strict-transport-security", "content-security-policy", "x-content-type-options",
    "x-frame-options", "referrer-policy", "permissions-policy"];
  const deadline = Date.now() + 12000;
  let current = "https://" + d + "/";
  for (let hop = 0; hop <= 5; hop++) {
    let r;
    try {
      r = await fetch(current, {
        redirect: "manual",
        headers: { "user-agent": UA },
        signal: AbortSignal.timeout(Math.max(1000, deadline - Date.now())),
      });
    } catch { return json({ domain: d, status: 0, headers: {} }); }
    if ([301, 302, 303, 307, 308].includes(r.status)) {
      const loc = r.headers.get("location");
      await cancelBody(r);
      if (!loc || hop === 5)
        return json({ domain: d, status: 0, headers: {}, error: "too_many_redirects" });
      let next;
      try { next = new URL(loc, current); } catch {
        return json({ domain: d, status: 0, headers: {}, error: "bad_redirect" });
      }
      // Every hop must stay https, on a public hostname, port 443,
      // with no embedded credentials.
      if (next.protocol !== "https:" || next.username || next.password ||
          (next.port && next.port !== "443") || !isPublicHostname(next.hostname))
        return json({ domain: d, status: 0, headers: {}, error: "bad_redirect" });
      current = next.href;
      continue;
    }
    const headers = {};
    for (const h of WANT) {
      const v = r.headers.get(h);
      headers[h] = v ? v.slice(0, 1000) : null;
    }
    const status = r.status;
    await cancelBody(r);
    let finalHost = d;
    try { finalHost = new URL(current).hostname; } catch {}
    return json({ domain: d, status, headers, final_url: current,
                  redirected: finalHost !== d, hops: hop });
  }
  return json({ domain: d, status: 0, headers: {}, error: "too_many_redirects" });
}

async function handle(request) {
  if (request.method !== "GET") return json({ error: "GET only" }, 405);
  const rate = rateCheck(request);
  if (rate.limited)
    return json({ error: "slow down" }, 429, { "retry-after": String(rate.retryAfter) });
  const url = new URL(request.url);
  const kind = url.searchParams.get("kind");
  if (kind === "username") {
    const u = (url.searchParams.get("u") || "").trim();
    if (!/^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,38}[A-Za-z0-9])?$/.test(u))
      return json({ error: "bad username" }, 400);
    const results = await Promise.all(SITES.map(s => probe(s, u)));
    return json({ username: u, checked: SITES.length, results });
  }
  if (kind === "headers") {
    const d = (url.searchParams.get("d") || "").trim().toLowerCase();
    if (!/^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(d) ||
        !isPublicHostname(d))
      return json({ error: "bad domain" }, 400);
    return handleHeaders(d);
  }
  return json({ error: "unknown kind" }, 400);
}
export default { fetch(request){ return handle(request); } };
