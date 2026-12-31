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
      const name = u.searchParams.get('name'), type = u.searchParams.get('type');
      if (name.includes('doesnotexist')) return json(route, { Status: 3 });
      const ans = (t, data) => ({ name, type: t, TTL: 300, data });
      if (type === 'A') return json(route, { Status: 0, Answer: [ans(1, '192.0.2.10')] });
      if (type === 'AAAA') return json(route, { Status: 0 });
      if (type === 'MX') return json(route, { Status: 0, Answer: [ans(15, '10 mail.example.')] });
      if (type === 'TXT' && name.startsWith('_dmarc'))
        return json(route, { Status: 0, Answer: [ans(16, '"v=DMARC1; p=reject; rua = mailto:secret-reports@example.com"')] });
      if (type === 'TXT') return json(route, { Status: 0, Answer: [ans(16, '"v=spf1 -all"')] });
      return json(route, { Status: 0 });
    }
    if (host === 'internetdb.shodan.io') return json(route, { ports: [80, 443], vulns: [] });
    if (host === 'crt.sh')
      return json(route, [{ name_value: 'ascendsecurity.co\nwww.ascendsecurity.co' }, { name_value: 'api.ascendsecurity.co' }, { name_value: '*.ascendsecurity.co' }]);
    if (host === 'web.archive.org')
      return json(route, [['urlkey', 'timestamp'], ['co,ascendsecurity)/', '20200102030405']]);
    if (host === 'ascendsecurity.co' && u.pathname === '/api/lookup') {
      if (u.searchParams.get('kind') === 'headers')
        return json(route, { domain: u.searchParams.get('d'), status: 200, headers: {
          'strict-transport-security': 'max-age=31536000; includeSubDomains',
          'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
          'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY',
          'referrer-policy': 'no-referrer', 'permissions-policy': 'camera=()' } });
      const name = u.searchParams.get('u');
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
check('fake username: grade capped, not 100', !text.includes('Score 100/100') && text.includes('Capped at'));
check('Sherlock credited', text.includes('Sherlock'));

// real username: found profiles + same-handle warning
text = await run(page, 'octocat');
check('octocat: GitHub found', text.includes('@octocat'));
check('octocat: footprint found', text.includes('profile found'));
check('octocat: same-handle warning', text.includes('Same handle does not mean same person'));

// domain: crt.sh chapter, DMARC rua masked, headers set
text = await run(page, 'ascendsecurity.co');
check('domain: crt.sh subdomains shown', text.includes('Hidden subdomains') && text.includes('api.ascendsecurity.co'));
check('domain: DMARC p=reject, rua masked', text.includes('p=reject') && !text.includes('secret-reports'));
check('domain: headers chapter set', text.includes('Website armour') && text.includes('strict-transport-security'));
check('domain: archive chapter', text.includes('First archived snapshot'));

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
