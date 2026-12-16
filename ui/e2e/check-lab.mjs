#!/usr/bin/env node
// Pre-flight for `npm run test:e2e`: is the demo lab UI reachable and serving the control API?
// Exit 0 = ready, 1 = not ready (message on stderr). Set UI_E2E_SKIP_IF_DOWN=1 to exit 0 with SKIP.
const base = (process.env.UI_BASE_URL || 'http://127.0.0.1:19180').replace(/\/$/, '');
const user = process.env.UI_USER || 'demo';
const pass = process.env.UI_PASS || 'demo';
const auth = 'Basic ' + Buffer.from(`${user}:${pass}`).toString('base64');
const skipIfDown = process.env.UI_E2E_SKIP_IF_DOWN === '1';

function notReady(msg) {
  const tag = skipIfDown ? 'SKIP' : 'ERROR';
  console[skipIfDown ? 'log' : 'error'](`${tag}: ${msg}`);
  console[skipIfDown ? 'log' : 'error'](
    '  Start the lab: ./demo/scripts/00-bootstrap.sh && (cd demo && docker compose up -d)',
  );
  console[skipIfDown ? 'log' : 'error'](`  UI: ${base}/ (basic auth ${user}/${pass}); see ui/README.md`);
  process.exit(skipIfDown ? 0 : 1);
}

async function get(path, headers = {}) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 5000);
  try {
    return await fetch(base + path, { headers, signal: ctl.signal, redirect: 'manual' });
  } finally {
    clearTimeout(t);
  }
}

let res;
try {
  res = await get('/');
} catch (e) {
  notReady(`lab UI not reachable at ${base} (${e.cause?.code || e.message})`);
}
if (res.status !== 401) {
  notReady(`expected 401 from ui-proxy at ${base}/ (got ${res.status}); is this the lab ui-proxy?`);
}

try {
  res = await get('/ui/config', { Authorization: auth });
} catch (e) {
  notReady(`ui-proxy up but /ui/config failed (${e.message})`);
}
if (res.status === 502 || res.status === 503 || res.status === 504) {
  notReady(
    `ui-proxy is up but the signer control API is unavailable (HTTP ${res.status}). ` +
      'Is the signer container running with control_listen on :9101?',
  );
}
if (res.status === 401) notReady(`basic auth ${user}:*** rejected by ui-proxy`);
if (!res.ok) notReady(`/ui/config returned HTTP ${res.status}`);

let zones;
try {
  const r = await get('/v1/zones', { Authorization: auth });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  zones = (await r.json()).zones || [];
} catch (e) {
  notReady(`/v1/zones failed (${e.message})`);
}
const apexes = new Set(zones.map((z) => z.apex));
const missing = ['manual-zsk-roll.', 'manual-ksk-roll.', 'manual-csk-roll.'].filter((z) => !apexes.has(z));
if (missing.length) notReady(`lab is missing manual roll zones: ${missing.join(', ')}`);

console.log(`OK: lab UI ready at ${base} (${zones.length} zones)`);
