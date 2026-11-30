// Dimension D : où sont hébergés les services, chez qui, avec quelle protection du routage.
// Sources publiques : RIPEstat (ASN, préfixe, géolocalisation, RPKI) et PeeringDB (présence aux IXP).
const { httpJson } = require('../util/common');

const SOURCEAPP = 'recherche-exposition-iiv';
const ripe = (endpoint, params) =>
  httpJson(`https://stat.ripe.net/data/${endpoint}/data.json?${new URLSearchParams({ ...params, sourceapp: SOURCEAPP })}`, { throttleKey: 'ripestat', minDelay: 500, retries: 2 });

const ipCache = new Map();
const asCache = new Map();
let maIxCache;
async function moroccanIxps() {
  if (maIxCache !== undefined) return maIxCache;
  const r = await httpJson('https://www.peeringdb.com/api/ix?country=MA', { throttleKey: 'peeringdb', retries: 2 });
  maIxCache = r.ok ? new Set((r.data.data || []).map((x) => x.id)) : null;
  return maIxCache;
}

async function asInfo(asn) {
  if (asCache.has(asn)) return asCache.get(asn);
  const ov = await ripe('as-overview', { resource: `AS${asn}` });
  const holder = ov.ok ? ov.data.data.holder : null;

  // Présence aux points d'échange marocains (PeeringDB) : liste des IXP du Maroc chargée une seule fois.
  const maIx = await moroccanIxps();
  let present = null;
  const nl = await httpJson(`https://www.peeringdb.com/api/netixlan?asn=${asn}`, { throttleKey: 'peeringdb', retries: 1 });
  let ixCount = null;
  if (nl.ok && Array.isArray(nl.data.data) && maIx) {
    const ids = new Set(nl.data.data.map((x) => x.ix_id));
    ixCount = ids.size;
    present = [...ids].some((id) => maIx.has(id));
  }
  const res = { asn, holder, ixCount, presentAtMoroccanIxp: present };
  asCache.set(asn, res);
  return res;
}

async function ipInfo(ip) {
  if (ipCache.has(ip)) return ipCache.get(ip);
  const ni = await ripe('network-info', { resource: ip });
  const asns = ni.ok ? ni.data.data.asns || [] : [];
  const prefix = ni.ok ? ni.data.data.prefix : null;
  const geo = await ripe('maxmind-geo-lite', { resource: ip });
  let country = null;
  if (geo.ok) {
    const loc = (((geo.data.data.located_resources || [])[0] || {}).locations || [])[0];
    country = loc && /^[A-Z]{2}$/.test(loc.country || '') ? loc.country : null; // « ? » = inconnu (souvent un CDN)
  }
  let rpki = null;
  if (asns[0] && prefix) {
    const rv = await ripe('rpki-validation', { resource: `AS${asns[0]}`, prefix });
    rpki = rv.ok ? rv.data.data.status : null; // valid | invalid | invalid_asn | invalid_length | unknown
  }
  const as = asns[0] ? await asInfo(asns[0]) : null;
  const res = { ip, asn: asns[0] || null, prefix, country, rpki, holder: as ? as.holder : null, presentAtMoroccanIxp: as ? as.presentAtMoroccanIxp : null };
  ipCache.set(ip, res);
  return res;
}

async function collectNetwork(dnsResult) {
  const roles = { web: [], mail: [], dns: [] };
  const take = (v) => (Array.isArray(v) ? v : []);
  roles.web = [...new Set([...take(dnsResult.A), ...take(dnsResult.wwwA)])];
  roles.mail = [...new Set(Object.values(dnsResult.mxIPs || {}).flatMap(take))];
  roles.dns = [...new Set(Object.values(dnsResult.nsIPs || {}).flatMap(take))];
  const out = { domain: dnsResult.domain, ips: {} };
  for (const [role, ips] of Object.entries(roles)) {
    out.ips[role] = [];
    for (const ip of ips.slice(0, 8)) out.ips[role].push(await ipInfo(ip));
  }
  return out;
}

module.exports = { collectNetwork, ipInfo, asInfo };
