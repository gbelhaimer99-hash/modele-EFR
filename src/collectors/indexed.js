// Dimensions E et V : services et vulnérabilités déjà indexés par Shodan (base de données consultée,
// aucun scan n'est lancé par nous). Enrichissement des CVE par le catalogue KEV (CISA) et l'EPSS (FIRST).
const config = require('../../config');
const { httpJson } = require('../util/common');

let kevSet = null;
async function loadKev() {
  if (kevSet) return kevSet;
  const r = await httpJson('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', { timeoutMs: 60000, maxBytes: 20_000_000, retries: 2 });
  kevSet = new Set(r.ok ? (r.data.vulnerabilities || []).map((v) => v.cveID) : []);
  if (!r.ok) console.warn('Catalogue KEV indisponible :', r.error || r.status);
  return kevSet;
}

const epssCache = new Map();
async function epss(cves) {
  const todo = cves.filter((c) => !epssCache.has(c));
  for (let i = 0; i < todo.length; i += 80) {
    const batch = todo.slice(i, i + 80);
    const r = await httpJson(`https://api.first.org/data/v1/epss?cve=${batch.join(',')}`, { throttleKey: 'epss', retries: 2 });
    if (r.ok) for (const row of r.data.data || []) epssCache.set(row.cve, Number(row.epss));
    for (const c of batch) if (!epssCache.has(c)) epssCache.set(c, null);
  }
  return Object.fromEntries(cves.map((c) => [c, epssCache.get(c)]));
}

function portCategory(port) {
  for (const [cat, ports] of Object.entries(config.sensitivePorts)) if (ports.includes(port)) return cat;
  return null;
}

async function shodanHost(ip) {
  if (!config.shodanKey) return { ip, skipped: 'SHODAN_API_KEY absente' };
  const r = await httpJson(`https://api.shodan.io/shodan/host/${ip}?key=${config.shodanKey}`, { throttleKey: 'shodan', retries: 1 });
  if (!r.ok) return { ip, notIndexed: r.status === 404, error: r.status === 404 ? null : (r.error || r.status) };
  const d = r.data;
  return {
    ip,
    lastUpdate: d.last_update,
    ports: d.ports || [],
    sensitive: (d.ports || []).map((p) => ({ port: p, category: portCategory(p) })).filter((x) => x.category),
    products: (d.data || []).map((s) => [s.product, s.version].filter(Boolean).join(' ')).filter(Boolean),
    vulns: Object.keys(d.vulns || {}),
    tags: d.tags || []
  };
}

async function collectIndexed(networkResult) {
  const ips = [...new Set(Object.values(networkResult.ips || {}).flat().map((x) => x.ip))];
  const hosts = [];
  for (const ip of ips.slice(0, 12)) hosts.push(await shodanHost(ip));
  const cves = [...new Set(hosts.flatMap((h) => h.vulns || []))];
  const kev = await loadKev();
  const scores = cves.length ? await epss(cves) : {};
  return {
    domain: networkResult.domain,
    hosts,
    cveCount: cves.length,
    kevCount: cves.filter((c) => kev.has(c)).length,
    epssMax: cves.length ? Math.max(0, ...Object.values(scores).filter((v) => v != null)) : 0,
    sensitiveServices: hosts.flatMap((h) => h.sensitive || []),
    // Liste des CVE gardée en interne pour la divulgation coordonnée ; jamais publiée par entité.
    cves
  };
}

module.exports = { collectIndexed, portCategory, loadKev };
