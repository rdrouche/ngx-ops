'use strict';
// #139 : chasse aux indicateurs. Catalogue valide, agrégation, tolérance aux pannes, garde-fous de la route (opt-in, admin, audit sans valeur).
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { makeApp, client } = require('./helpers');
const { HUNTS, SEVERITIES, catalogue, findHunt, runHunt, summarize } = require('../features/logstore/hunts');
const { buildEventsQuery } = require('../features/logstore/explorer');

const P = '/api/hub/v1';
const PW = 'correct horse battery';
const TOKEN = 'R'.repeat(32);
const EV = (over = {}) => ({ id: 1, ts: '2026-11-10T10:00:00Z', instance_id: 'srv-1', source: 'access', action: 'allowed', site: 'a.example', ip: '203.0.113.9', ip_key: null, method: 'GET', path: '/x/aspnet_webadmin/y', query_hash: 'deadbeef', status: 200, bytes: 1, rt_ms: 1, ua: 'curl/8', referer_host: null, country: 'FR', bot_class: null, rule: null, extra: null, ...over });

test('catalogue : identifiants uniques, sévérités connues, tous les filtres passent la liste blanche', () => {
  const ids = new Set();
  for (const h of HUNTS) {
    assert.ok(/^[a-z0-9_]+$/.test(h.id) && !ids.has(h.id)); ids.add(h.id);
    const cids = new Set();
    for (const c of h.checks) {
      assert.ok(!cids.has(c.id), `${h.id}/${c.id} dupliqué`); cids.add(c.id);
      assert.ok(SEVERITIES.includes(c.severity));
      assert.ok(Object.keys(c.filters).length >= 1);
      assert.doesNotThrow(() => buildEventsQuery({ hours: 24, ...c.filters }), `${h.id}/${c.id}`);
    }
  }
  assert.ok(findHunt('nemesiis')); assert.equal(findHunt('../x'), null); assert.equal(findHunt('__proto__'), null);
  const cat = catalogue(); cat[0].checks[0].filters.path = 'modifié'; assert.notEqual(HUNTS[0].checks[0].filters.path, 'modifié'); // copie défensive
});

test('filtre path_min_len : borné, entier', () => {
  assert.equal(buildEventsQuery({ path_min_len: '260' }).query.path_min_len, '260');
  assert.equal(buildEventsQuery({ path_min_len: 260 }).query.path_min_len, '260');
  for (const b of ['0', '2049', '-1', 'x', '12.5', '1e3']) assert.throws(() => buildEventsQuery({ path_min_len: b }), (e) => e.code === 'bad_filter', b);
});

test('agrégation : compteurs, 2xx, IP distinctes, échantillons bornés', () => {
  const evs = Array.from({ length: 8 }, (_, i) => ({ ts: `2026-11-10T10:0${i}:00Z`, instance: i % 2 ? 'srv-2' : 'srv-1', site: 'a.example', ip: i < 5 ? '203.0.113.1' : '203.0.113.2', status: i === 0 ? 200 : 404, method: 'GET', path: '/p', source: 'access', action: 'allowed' }));
  const s = summarize(evs, 200);
  assert.equal(s.count, 8); assert.equal(s.ok, 1); assert.equal(s.distinct_ips, 2); assert.equal(s.more, false);
  assert.deepEqual(s.instances, ['srv-1', 'srv-2']); assert.equal(s.samples.length, 5); assert.equal(s.top_ips[0].ip, '203.0.113.1');
  assert.equal(s.first_seen, '2026-11-10T10:00:00.000Z'); assert.equal(summarize(evs, 8).more, true);
  assert.deepEqual(summarize([], 200).samples, []);
});

test('exécution : un contrôle en échec n’interrompt pas les autres ; seul le code d’erreur est renvoyé', async () => {
  const seen = [];
  const hunt = { id: 't', checks: [{ id: 'a', label: 'A', severity: 'high', filters: { path: 'a' } }, { id: 'b', label: 'B', severity: 'low', filters: { path: 'b' } }, { id: 'c', label: 'C', severity: 'low', filters: { path_min_len: 300 } }] };
  const r = await runHunt(hunt, { hours: '24', fetchEvents: async (q) => { seen.push(q); if (q.path === 'b') throw Object.assign(new Error('secret interne'), { code: 'timeout' }); return { events: [EV()] }; } });
  assert.equal(r.results.length, 3); assert.equal(r.results[0].count, 1); assert.equal(r.results[1].error, 'timeout'); assert.ok(!JSON.stringify(r).includes('secret interne'));
  assert.equal(seen.find((q) => q.path_min_len).path_min_len, '300'); assert.ok(seen.every((q) => q.since === '24h' && q.limit === 200));
  assert.deepEqual(r.used, ['path', 'path_min_len']);
});

function fakeStore(handler) {
  const calls = [];
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'); calls.push({ path: u.pathname, q: Object.fromEntries(u.searchParams) });
    const json = (code, o) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)); };
    if (req.headers.authorization !== `Bearer ${TOKEN}`) return json(401, {});
    return handler(u, json);
  });
  return new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve({ calls, url: `http://127.0.0.1:${srv.address().port}`, close: () => new Promise((r) => { srv.close(r); srv.closeAllConnections?.(); }) })));
}
async function setup(over = {}) {
  process.env.HUB_LOGSTORE_TOKEN = TOKEN;
  const e = await makeApp(over);
  await e.users.create({ username: 'root', password: PW, role: 'admin' });
  await e.users.create({ username: 'lecteur', password: PW, role: 'viewer' });
  const viewer = client(e.base); await viewer.post(`${P}/auth/login`, { username: 'lecteur', password: PW });
  const admin = client(e.base); await admin.post(`${P}/auth/login`, { username: 'root', password: PW });
  return { ...e, viewer, admin, anon: client(e.base) };
}
const cfg = (url, on = true) => ({ logstore: { enabled: true, url, explorer: { enabled: on } } });

test('route : désactivée par défaut, réservée aux admins, chasse inconnue refusée', async () => {
  const fs = await fakeStore((u, json) => json(200, { events: [EV()], next_cursor: null }));
  const off = await setup(cfg(fs.url, false));
  try { assert.equal((await off.admin.get(`${P}/logstore/explorer/hunts`)).status, 404); } finally { await off.app.stop(); }
  const on = await setup(cfg(fs.url));
  try {
    assert.equal((await on.anon.get(`${P}/logstore/explorer/hunts`)).status, 401);
    assert.equal((await on.viewer.get(`${P}/logstore/explorer/hunts`)).status, 403);
    const cat = await on.admin.get(`${P}/logstore/explorer/hunts`); assert.equal(cat.status, 200); assert.ok(cat.json.hunts.find((h) => h.id === 'nemesiis'));
    for (const q of ['', '?hunt=inconnue', '?hunt=__proto__', '?hunt=nemesiis&hours=0', '?hunt=nemesiis&instance=../x']) assert.equal((await on.admin.get(`${P}/logstore/explorer/hunts/run${q}`)).status, 400, q);
    assert.equal(fs.calls.length, 0, 'aucun appel sortant sur une requête invalide');
  } finally { await on.app.stop(); await fs.close(); }
});

test('route : exécution complète, audit sans valeur ni IP, panne totale = 502, panne partielle signalée', async () => {
  let mode = 'ok';
  const fs = await fakeStore((u, json) => {
    if (mode === 'down') return json(500, {});
    if (mode === 'partial' && u.searchParams.get('path') === '/winsxs/') return json(500, {});
    return json(200, { events: [EV(), EV({ id: 2, status: 404, ip: '198.51.100.7' })], next_cursor: null });
  });
  const e = await setup(cfg(fs.url));
  try {
    const r = await e.admin.get(`${P}/logstore/explorer/hunts/run?hunt=nemesiis&hours=168&site=a.example`);
    assert.equal(r.status, 200); assert.equal(r.json.partial, false); assert.equal(r.json.results.length, HUNTS.find((h) => h.id === 'nemesiis').checks.length);
    assert.equal(r.json.results[0].count, 2); assert.equal(r.json.results[0].ok, 1); assert.equal(r.json.results[0].distinct_ips, 2);
    assert.ok(fs.calls.every((c) => c.path === '/v1/events' && c.q.since === '168h' && c.q.site === 'a.example'));
    const audit = JSON.stringify(await e.app.ctx.db.all('SELECT action, target, detail FROM audit WHERE action LIKE ?', ['logstore.explorer.%']));
    assert.ok(audit.includes('logstore.explorer.hunt'));
    assert.ok(!audit.includes('203.0.113.9') && !audit.includes('aspnet_webadmin') && !audit.includes('a.example'), 'audit sans valeur');
    mode = 'partial';
    const p = await e.admin.get(`${P}/logstore/explorer/hunts/run?hunt=nemesiis`); assert.equal(p.status, 200); assert.equal(p.json.partial, true); assert.ok(p.json.results.some((x) => x.error));
    mode = 'down';
    assert.equal((await e.admin.get(`${P}/logstore/explorer/hunts/run?hunt=secrets`)).status, 502);
  } finally { await e.app.stop(); await fs.close(); }
});

test('i18n : chaque libellé du catalogue possède une traduction anglaise', async () => {
  const { EN } = await import('../public/assets/js/i18n-en.js');
  const miss = [];
  for (const h of HUNTS) for (const k of [h.name, h.note, ...h.checks.map((c) => c.label)]) if (!(k in EN)) miss.push(k);
  assert.deepEqual(miss, []);
});
