#!/usr/bin/env node
/*
 * browser_exec.js --url <url> [--js '<expression>'] [--jar /workspace/waf_cookies.json]
 *
 * Headless Chromium helper for work a human would otherwise do in the browser
 * console: load a page through the task's egress proxy, let a JS/bot challenge
 * settle, optionally evaluate a JS expression (awaited; e.g. fetch('/api/x')
 * inside the page's authenticated context), and print a JSON result:
 *   {status,url,title,text,result,cookies,saved_to_jar}
 * Cookies are merged into the WafHTTP cookie jar (waf_cookies.json) so later
 * WafHTTP/curl_cffi calls reuse the clearance/session automatically.
 *
 * Env: CHROMIUM (default /usr/local/bin/chromium), HTTPS_PROXY, BROWSER_JS,
 *      CF_TIMEOUT_MS (default 45000), ARTEX_TASK_ID.
 */
const fs = require('fs');

let puppeteer;
try {
  puppeteer = require('puppeteer-core');
} catch {
  console.error('[!] puppeteer-core not resolvable (NODE_PATH=/usr/local/lib/node_modules)');
  process.exit(1);
}

function arg(name, def) {
  const i = process.argv.indexOf(name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

const url = arg('--url', '');
const jsExpr = arg('--js', process.env.BROWSER_JS || '');
const jarPath = arg('--jar', '/workspace/waf_cookies.json');
const timeout = parseInt(process.env.CF_TIMEOUT_MS || '45000', 10);
const chromium = process.env.CHROMIUM || '/usr/local/bin/chromium';
const proxy = process.env.HTTPS_PROXY || process.env.https_proxy || '';
if (!url) {
  console.error('usage: browser_exec.js --url <url> [--js <expression>] [--jar waf_cookies.json]');
  process.exit(2);
}

const CHALLENGE_TEXT = [
  'just a moment', 'checking your browser', 'verifying you are human',
  'enable javascript and cookies', 'attention required',
];

async function settled(page) {
  try {
    const text = await page.evaluate(() => (document.body && document.body.innerText || '').slice(0, 4000).toLowerCase());
    const title = (await page.title()).toLowerCase();
    if (title.includes('just a moment')) return false;
    return !CHALLENGE_TEXT.some((m) => text.includes(m));
  } catch {
    return false;
  }
}

function mergeJar(jarPath, host, cookies) {
  if (!jarPath || !cookies || !cookies.length) return false;
  const taskID = process.env.ARTEX_TASK_ID || '';
  const key = `${taskID}|${host.toLowerCase()}`;
  let data = {};
  try {
    data = JSON.parse(fs.readFileSync(jarPath, 'utf8'));
    if (!data || typeof data !== 'object' || Array.isArray(data)) data = {};
  } catch {
    data = {};
  }
  const cur = data[key] && typeof data[key] === 'object' ? data[key] : {};
  for (const c of cookies) {
    if (c && c.name) cur[c.name] = String(c.value ?? '');
  }
  data[key] = cur;
  try {
    fs.writeFileSync(jarPath, JSON.stringify(data), { mode: 0o600 });
    return true;
  } catch (e) {
    console.error('[!] jar write failed: ' + e.message);
    return false;
  }
}

(async () => {
  const browser = await puppeteer.launch({
    executablePath: chromium,
    headless: 'new',
    args: ['--no-sandbox', '--disable-dev-shm-usage', ...(proxy ? [`--proxy-server=${proxy}`] : [])],
  });
  try {
    const page = await browser.newPage();
    let resp = null;
    try {
      resp = await page.goto(url, { waitUntil: 'domcontentloaded', timeout });
    } catch (e) {
      console.error('[i] navigation: ' + e.message);
    }
    const deadline = Date.now() + timeout;
    let ok = await settled(page);
    while (!ok && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 1500));
      ok = await settled(page);
    }
    let result = null;
    if (jsExpr) {
      try {
        result = await page.evaluate(async (expr) => {
          // eslint-disable-next-line no-new-func
          const fn = new Function('return (' + expr + ');');
          const v = await fn();
          if (v && typeof v === 'object' && !Array.isArray(v)) {
            try { return JSON.parse(JSON.stringify(v)); } catch { return String(v); }
          }
          return v;
        }, jsExpr);
      } catch (e) {
        result = { error: e.message };
      }
    }
    const text = await page.evaluate(() => (document.body && document.body.innerText || '').slice(0, 12000));
    const title = await page.title();
    const cookies = await page.cookies();
    const host = new URL(url).hostname;
    const saved = mergeJar(jarPath, host, cookies);
    console.log(JSON.stringify({
      status: resp ? resp.status() : 0,
      url: page.url(),
      title,
      challenge_cleared: ok,
      text,
      result,
      cookies: cookies.map((c) => ({ name: c.name, domain: c.domain, path: c.path, expires: c.expires })),
      saved_to_jar: saved,
    }));
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error('[!] ' + e.message);
  process.exit(1);
});
