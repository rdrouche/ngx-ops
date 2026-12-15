'use strict';
/**
 * #139 : chasse aux indicateurs. Catalogue DONNÉES (aucune logique) de recherches prédéfinies sur le log store, et exécuteur.
 * Chaque contrôle = un jeu de filtres de GET /v1/events (liste blanche de buildEventsQuery) ; le log store fait une recherche « contient »
 * insensible à la casse (pas de regex). Ajouter une chasse = ajouter un objet ci-dessous (test : test/logstore-hunts.test.js).
 * Limite connue : le log store ne garde ni corps de requête ni chaîne de requête (seulement son empreinte) ; un résultat vide ne prouve
 * donc pas l'absence d'exploitation, et un résultat non vide désigne des requêtes à examiner, pas une compromission avérée.
 */
const { buildEventsQuery, shapeEvents } = require('./explorer');

const HUNTS = [
  {
    id: 'nemesiis',
    name: 'NemesIIS (IIS / ASP.NET)',
    note: 'Indicateurs publics de l’exploitation NemesIIS (Acronis TRU). Seuls les accès web sont visibles : le correctif Microsoft reste la seule protection.',
    checks: [
      { id: 'webadmin', label: 'Chemin aspnet_webadmin', severity: 'high', filters: { path: 'aspnet_webadmin' } },
      { id: 'netfx4', label: 'Chemin netfx4-aspnet', severity: 'high', filters: { path: 'netfx4-aspnet' } },
      { id: 'winsxs', label: 'Accès à /winsxs/', severity: 'high', filters: { path: '/winsxs/' } },
      { id: 'long_path', label: 'Chemin de 260 caractères ou plus', severity: 'medium', filters: { path_min_len: 260 } },
      { id: 'cookieless_s', label: 'Session sans cookie (s(…))', severity: 'medium', filters: { path: '/(s(' } },
      { id: 'cookieless_a', label: 'Session sans cookie (a(…))', severity: 'medium', filters: { path: '/(a(' } },
      { id: 'cookieless_f', label: 'Session sans cookie (f(…))', severity: 'medium', filters: { path: '/(f(' } },
      { id: 'aspx_ok', label: 'Page .aspx servie (200)', severity: 'medium', filters: { path: '.aspx', status: '200' } },
      { id: 'vti', label: 'Chemin _vti_', severity: 'medium', filters: { path: '_vti_' } },
      { id: 'iis_files', label: 'Fichier web.config', severity: 'low', filters: { path: 'web.config' } },
      { id: 'trace_axd', label: 'Page trace.axd', severity: 'low', filters: { path: 'trace.axd' } },
      { id: 'elmah_axd', label: 'Page elmah.axd', severity: 'low', filters: { path: 'elmah.axd' } },
    ],
  },
  {
    id: 'secrets',
    name: 'Fuites de secrets et de dépôts',
    note: 'Recherche de fichiers sensibles demandés par des scanners ; un statut 200 sur ces chemins est à traiter en priorité.',
    checks: [
      { id: 'env_ok', label: 'Fichier .env servi (200)', severity: 'high', filters: { path: '/.env', status: '200' } },
      { id: 'git_ok', label: 'Dépôt .git servi (200)', severity: 'high', filters: { path: '/.git/', status: '200' } },
      { id: 'wpconfig', label: 'wp-config (sauvegardes)', severity: 'high', filters: { path: 'wp-config', status: '200' } },
      { id: 'aws', label: 'Dossier .aws', severity: 'medium', filters: { path: '/.aws/' } },
      { id: 'ssh_key', label: 'Clé SSH (id_rsa)', severity: 'medium', filters: { path: 'id_rsa' } },
    ],
  },
];

const SEVERITIES = ['high', 'medium', 'low'];
const SAMPLES = 5; const IPS = 5; const DEF_LIMIT = 200; const DEF_CONCURRENCY = 4;

/** Catalogue public (sans filtres internes sensibles : ils servent à l'affichage seulement). */
function catalogue() {
  return HUNTS.map((h) => ({ id: h.id, name: h.name, note: h.note, checks: h.checks.map((c) => ({ id: c.id, label: c.label, severity: c.severity, filters: { ...c.filters } })) }));
}
const findHunt = (id) => HUNTS.find((h) => h.id === id) || null;

/** Agrège les événements d'un contrôle : compteurs, IP distinctes, instances, sites, 2xx, échantillons. */
function summarize(events, limit) {
  const ips = new Map(); const inst = new Set(); const sites = new Set();
  let ok = 0; let first = null; let last = null;
  for (const e of events) {
    const who = e.ip || e.ip_key; if (who) ips.set(who, (ips.get(who) || 0) + 1);
    if (e.instance) inst.add(e.instance); if (e.site) sites.add(e.site);
    if (e.status >= 200 && e.status < 300) ok += 1;
    const t = Date.parse(e.ts); if (!Number.isNaN(t)) { if (first === null || t < first) first = t; if (last === null || t > last) last = t; }
  }
  return {
    count: events.length, more: events.length >= limit, ok, distinct_ips: ips.size,
    top_ips: [...ips.entries()].sort((a, b) => b[1] - a[1]).slice(0, IPS).map(([ip, count]) => ({ ip, count })),
    instances: [...inst].sort(), sites: [...sites].sort().slice(0, 20),
    first_seen: first === null ? null : new Date(first).toISOString(), last_seen: last === null ? null : new Date(last).toISOString(),
    samples: events.slice(0, SAMPLES).map((e) => ({ ts: e.ts, instance: e.instance, site: e.site, ip: e.ip || e.ip_key || null, method: e.method, path: e.path, status: e.status, source: e.source, action: e.action })),
  };
}

/**
 * Exécute une chasse. `fetchEvents(query)` renvoie la réponse brute du log store. Un échec d'un contrôle n'interrompt pas les autres
 * (code d'erreur seulement, jamais de message brut).
 * @returns {Promise<{hunt:string, results:object[], used:string[]}>}
 */
async function runHunt(hunt, { hours, instance, site, fetchEvents, limit = DEF_LIMIT, concurrency = DEF_CONCURRENCY }) {
  const common = { hours, instance, site, limit };
  const queries = hunt.checks.map((c) => buildEventsQuery({ ...common, ...c.filters }, { maxLimit: 500, defaultLimit: limit })); // valide aussi le catalogue
  const out = new Array(hunt.checks.length);
  let next = 0;
  async function worker() {
    while (next < queries.length) {
      const i = next; next += 1; const c = hunt.checks[i];
      try {
        const { events } = shapeEvents(await fetchEvents(queries[i].query), queries[i].query.limit);
        out[i] = { id: c.id, label: c.label, severity: c.severity, ...summarize(events, queries[i].query.limit) };
      } catch (e) { out[i] = { id: c.id, label: c.label, severity: c.severity, error: (e && e.code) || 'error' }; }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, queries.length) }, worker));
  const used = [...new Set(queries.flatMap((q) => q.used))].filter((n) => n !== 'cursor');
  return { hunt: hunt.id, results: out, used };
}

module.exports = { HUNTS, SEVERITIES, catalogue, findHunt, runHunt, summarize };
