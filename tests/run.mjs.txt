// Real-browser test of the exact release build. Public sources are
// mocked at the network layer so results are deterministic; the page
// code under test is byte-for-byte the shipped build.
// Run: npm install && CHROME=/path/to/chrome npm test
import { chromium } from 'playwright-core';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = process.env.ROOT || path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const types = { '.html': 'text/html', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.css': 'text/css', '.md': 'text/plain' };
const server = http.createServer((req, res) => {
  const p = path.join(root, decodeURIComponent(req.url.split('?')[0] === '/' ? '/index.html' : req.url.split('?')[0]));
  if (!p.startsWith(root) || !fs.existsSync(p)) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { 'Content-Type': types[path.extname(p)] || 'application/octet-stream' });
  fs.createReadStream(p).pipe(res);
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}/`;
const browser = await chromium.launch({ executablePath: process.env.CHROME, args: ['--no-sandbox'] });
const results = [];
const check = (name, ok, detail = '') => { results.push({ name, ok }); console.log((ok ? 'PASS' : 'FAIL'), name, detail); };

// ---- mocked public sources ----
let helperOff = false;
let crtArchiveDown = false, headersDown = false, insecure = false;
let spfSoft = false, archiveOnly = false, emptyFootprint = false;
let malformedFootprint = false, dmarcPct0 = false;
const json = (route, body, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
async function mock(page) {
  await page.route('**/*', async route => {
    const u = new URL(route.request().url());
    const host = u.hostname;
    if (host === '127.0.0.1') {
      if (helperOff && u.pathname === '/config.js')
        return route.fulfill({ contentType: 'text/javascript', body: 'window.DOSSIER_HELPER = "";' });
      return route.continue();
    }
    if (host === 'api.xposedornot.com')
      return json(route, { breaches: [['ExampleBreach2020', 'ExampleBreach2023']] });
    if (host === 'api.github.com') {
      const name = decodeURIComponent(u.pathname.split('/').pop());
      if (name === 'octocat' || name === 'test')
        return json(route, { login: name, name: 'The Octocat', created_at: '2011-01-25T18:44:36Z', public_repos: 8, followers: 100, html_url: 'https://github.com/' + name });
      return json(route, { message: 'Not Found' }, 404);
    }
    if (host === 'keybase.io') {
      const name = u.searchParams.get('usernames');
      if (name === 'octocat')
        return json(route, { status: { code: 0 }, them: [{ proofs_summary: { all: [{ proof_type: 'github', nametag: 'octocat' }] } }] });
      return json(route, { status: { code: 0 }, them: [null] });
    }
    if (host === 'www.gravatar.com') return route.fulfill({ status: 404, body: '' });
    if (host === 'cloudflare-dns.com' || host === 'dns.google') {
      if (archiveOnly) return route.abort();
      const name = u.searchParams.get('name'), type = u.searchParams.get('type');
      if (name.includes('doesnotexist')) return json(route, { Status: 3 });
      const ans = (t, data) => ({ name, type: t, TTL: 300, data });
      if (type === 'A') return json(route, { Status: 0, Answer: [ans(1, '192.0.2.10')] });
      if (type === 'AAAA') return json(route, { Status: 0 });
      if (type === 'MX') return json(route, { Status: 0, Answer: [ans(15, '10 mail.example.')] });
      if (type === 'TXT' && name.startsWith('_dmarc'))
        return insecure ? json(route, { Status: 0 })
          : json(route, { Status: 0, Answer: [ans(16, dmarcPct0 ? '"v=DMARC1; p=reject; pct=0"' : '"v=DMARC1; p=reject; rua = mailto:secret-reports@example.com"')] });
      if (type === 'TXT')
        return insecure ? json(route, { Status: 0 })
          : json(route, { Status: 0, Answer: [ans(16, spfSoft ? '"v=spf1 include:_spf.example ~all"' : '"v=spf1 -all"')] });
      return json(route, { Status: 0 });
    }
    if (host === 'internetdb.shodan.io') { if (archiveOnly) return route.abort(); return json(route, { ports: [80, 443], vulns: [] }); }
    if (host === 'crt.sh') {
      if (crtArchiveDown || archiveOnly) return route.abort();
      return json(route, [{ name_value: 'ascendsecurity.co\nwww.ascendsecurity.co' }, { name_value: 'api.ascendsecurity.co' }, { name_value: '*.ascendsecurity.co' }]); }
    if (host === 'web.archive.org') {
      if (crtArchiveDown) return route.abort();
      return json(route, [['urlkey', 'timestamp'], ['co,ascendsecurity)/', '20200102030405']]); }
    if (host === 'ascendsecurity.co' && u.pathname === '/api/lookup') {
      if (u.searchParams.get('kind') === 'headers') {
        if (headersDown || archiveOnly) return route.abort();
        const H = insecure
          ? { 'strict-transport-security': null, 'content-security-policy': null,
              'x-content-type-options': null, 'x-frame-options': null,
              'referrer-policy': null, 'permissions-policy': null }
          : { 'strict-transport-security': 'max-age=31536000; includeSubDomains',
              'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
              'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY',
              'referrer-policy': 'no-referrer', 'permissions-policy': 'camera=()' };
        return json(route, { domain: u.searchParams.get('d'), status: 200, headers: H });
      }
      const name = u.searchParams.get('u');
      if (emptyFootprint) return json(route, { username: name, checked: 0, results: [] });
      if (malformedFootprint) return json(route, { username: name, checked: 1, results: [{}] });
      const found = name === 'octocat' ? ['YouTube', 'Steam Community (User)'] : [];
      const sites = ['TikTok', 'YouTube', 'Steam Community (User)', 'Imgur', 'GitLab'];
      return json(route, { username: name, checked: sites.length, results: sites.map(n => ({
        name: n, link: 'https://example.com/' + name, status: 200,
        exists: n === 'Imgur' ? null : found.includes(n) })) });
    }
    return route.abort();
  });
}
async function run(page, q) {
  await page.goto(base);
  await page.fill('#q', q);
  await page.click('button.go');
  await page.waitForSelector('#results', { state: 'visible', timeout: 20000 }).catch(() => {});
  await page.waitForTimeout(300);
  return page.evaluate(() => document.querySelector('#results').textContent);
}

const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
await mock(page);
const errors = [];
page.on('pageerror', e => errors.push(String(e)));

// empty + wrong input: nothing checked, plain hint
await page.goto(base);
await page.click('button.go');
check('empty input shows hint', await page.evaluate(() => document.querySelector('#hint').style.display === 'block'));
let text = await run(page, 'https://example.com/someone');
check('URL input rejected, nothing checked', await page.evaluate(() =>
  document.querySelector('#hint').textContent.includes('Nothing was checked')));

// fake username: no invented profiles, Imgur unknown caps the grade
text = await run(page, 'ascendtestuser99999');
check('fake username: no profiles invented', text.includes('No profiles found on the sites that answered'));
check('fake username: unknown named (Imgur)', text.includes('Could not confirm: Imgur'));
check('fake username: capped at 89, not tanked', text.includes('Score 89/100') && text.includes('Capped at 89'));
check('Sherlock credited', text.includes('Sherlock'));

// real username: found profiles + same-handle warning
text = await run(page, 'octocat');
check('octocat: GitHub found', text.includes('@octocat'));
check('octocat: footprint found', text.includes('profile found'));
check('octocat: same-handle warning', text.includes('Same handle does not mean same person'));
check('octocat: deductions listed', text.includes('Why this score') && text.includes('-8: GitHub') && text.includes('-10: Keybase'));
check('octocat: non-binding cap not claimed', text.includes('Unknowns cap this at 89') && !text.includes('Capped at 89'));

// domain: crt.sh chapter, DMARC rua masked, headers set
text = await run(page, 'ascendsecurity.co');
check('domain: crt.sh subdomains shown', text.includes('Hidden subdomains') && text.includes('api.ascendsecurity.co'));
check('domain: DMARC p=reject, rua masked', text.includes('p=reject') && !text.includes('secret-reports'));
check('domain: headers chapter set', text.includes('Website armour') && text.includes('strict-transport-security'));
check('domain: archive chapter', text.includes('First archived snapshot'));
check('domain secure: 100, no deductions', text.includes('Score 100/100') && text.includes('No deductions from the checks that answered'));

// crt/archive unknown must NOT tank a secure domain (was grade C)
crtArchiveDown = true;
text = await run(page, 'ascendsecurity.co');
check('crt/archive unknown: 89/B cap, not C', text.includes('Score 89/100') && text.includes('Capped at 89'));
check('crt/archive unknown: reasons named', text.includes('certificate records') && text.includes('the archive'));
crtArchiveDown = false;

// headers unknown: capped 89, unknown never clear
headersDown = true;
text = await run(page, 'ascendsecurity.co');
check('headers unknown: capped 89', text.includes('Score 89/100') && text.includes('Capped at 89: security headers'));
headersDown = false;

// missing SPF/DMARC/headers still deducts, listed
insecure = true;
text = await run(page, 'ascendsecurity.co');
check('insecure: SPF/DMARC/header deductions listed',
  text.includes('-6: No SPF') && text.includes('-6: No DMARC') && text.includes('-8: 6 security headers'));
check('insecure: score docked', text.includes('Score 80/100'));
insecure = false;

// SPF ~all deducts 5, listed
spfSoft = true;
text = await run(page, 'ascendsecurity.co');
check('SPF ~all: -5 listed', text.includes('Score 95/100') && text.includes('-5: SPF ends in ~all'));
spfSoft = false;

// archive-only: near-zero coverage = no grade, not 89/B
archiveOnly = true;
text = await run(page, 'ascendsecurity.co');
check('archive-only: no grade', text.includes('No score') && !text.includes('Score 89/100'));
archiveOnly = false;

// empty footprint helper output: unknown, capped, never A/100
emptyFootprint = true;
text = await run(page, 'ascendtestuser99999');
check('empty footprint: unknown, capped 74, never A', text.includes('no usable results') && text.includes('Score 74/100'));
emptyFootprint = false;

// long username: footprint still checked per-site, capped by Imgur unknown
text = await run(page, 'a'.repeat(50));
check('long username: footprint checked, capped 89', text.includes('Score 89/100') && text.includes('Could not confirm: Imgur'));

// helper off, fake username: footprint is main chapter -> cap 74
helperOff = true;
text = await run(page, 'ascendtestuser99999');
check('helper off fake user: capped 74', text.includes('Score 74/100') && text.includes('Capped at 74'));
helperOff = false;

// malformed footprint: unknown, never green not-found
malformedFootprint = true;
text = await run(page, 'ascendtestuser99999');
check('malformed footprint: unknown not clear', text.includes('Could not confirm') && !text.includes('No profiles found on checked sites'));
malformedFootprint = false;

// DMARC pct=0 deducts like no policy
dmarcPct0 = true;
text = await run(page, 'ascendsecurity.co');
check('DMARC pct=0: -6 listed', text.includes('Score 94/100') && text.includes('pct=0 means'));
dmarcPct0 = false;

// NXDOMAIN: no grade, dependent chapters suppressed
text = await run(page, 'doesnotexist-ascend-test.example.com');
check('NXDOMAIN: no grade', text.includes('No score') && text.includes('does not appear to exist'));

// email: breaches chapter
text = await run(page, 'test@example.com');
check('email: breaches listed', text.includes('ExampleBreach2020') && text.includes('known breaches expose this email'));

// helper disabled: footprint unknown/off, never clear
helperOff = true;
text = await run(page, 'octocat');
check('helper off: footprint unknown, not clear', text.includes('Profile check is off') && text.includes('unknown'));
helperOff = false;

// mobile 390: no horizontal overflow, results render
const mob = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
await mock(mob);
text = await run(mob, 'ascendsecurity.co');
const overflow = await mob.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
check('mobile 390: no horizontal overflow', overflow <= 0, 'overflow=' + overflow);
check('mobile 390: results render', text.includes('Exposure grade'));
if (process.env.EVIDENCE) {
  fs.mkdirSync(process.env.EVIDENCE, { recursive: true });
  await mob.screenshot({ path: path.join(process.env.EVIDENCE, 'mobile-390.png'), fullPage: true });
  await page.screenshot({ path: path.join(process.env.EVIDENCE, 'desktop.png') });
}
check('no page errors', errors.length === 0, errors.join('; '));

await browser.close();
server.close();
const failed = results.filter(r => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} passed`);
process.exit(failed.length ? 1 : 0);
