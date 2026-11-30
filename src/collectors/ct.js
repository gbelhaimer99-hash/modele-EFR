// Dimension E : étendue de la surface, à partir des journaux de transparence des certificats (crt.sh).
// On lit seulement des noms déjà publiés ; aucun sous-domaine n'est visité.
const config = require('../../config');
const { httpJson, httpGet, sleep, log } = require('../util/common');

function classifyName(name) {
  const labels = name.split('.');
  const words = new Set();
  for (const l of labels) for (const w of l.split(/[-_]/)) words.add(w);
  return config.sensitiveSubdomainWords.filter((w) => words.has(w) || labels.some((l) => l.startsWith(w) && /\d+$/.test(l.slice(w.length))));
}

// Source de secours : Cert Spotter (SSLMate), même journaux de transparence, format différent.
async function collectCertSpotter(domain) {
  const key = process.env.CERTSPOTTER_KEY;
  const url = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names&expand=issuer`;
  const headers = { accept: 'application/json', ...(key ? { authorization: `Bearer ${key}` } : {}) };
  let r;
  for (let attempt = 0; attempt < 3; attempt++) {
    r = await httpGet(url, { throttleKey: 'certspotter', minDelay: 2000, timeoutMs: 60000, retries: 1, maxBytes: 30_000_000, headers });
    if (r.status !== 429) break;
    // Quota atteint : on attend le délai demandé par le service (plafonné à 15 minutes), puis on réessaie.
    const wait = Math.min(900, Number((r.headers || {})['retry-after']) || 300);
    log(`   Cert Spotter : quota atteint, attente de ${wait} s`);
    await sleep(wait * 1000);
  }
  if (!r.ok) return { ok: false, error: r.error || `HTTP ${r.status}` };
  let data;
  try { data = JSON.parse(r.body); } catch (e) { return { ok: false, error: 'JSON invalide' }; }
  // Conversion au format crt.sh attendu plus bas.
  return { ok: true, data: (data || []).map((c) => ({ name_value: (c.dns_names || []).join('\n'), issuer_name: c.issuer ? `O=${c.issuer.friendly_name || c.issuer.name || ''}` : '', not_before: c.not_before })) };
}

async function collectCt(domain) {
  const url = `https://crt.sh/?q=${encodeURIComponent('%.' + domain)}&output=json`;
  let r = await httpJson(url, { throttleKey: 'crtsh', timeoutMs: 60000, retries: 2, maxBytes: 30_000_000 });
  let source = 'crt.sh';
  if (!r.ok) {
    const fallback = await collectCertSpotter(domain);
    if (!fallback.ok) return { domain, error: `crt.sh : ${r.error || 'HTTP ' + r.status} ; Cert Spotter : ${fallback.error}` };
    r = fallback; source = 'certspotter';
  }
  const names = new Set();
  let wildcard = 0;
  const issuers = new Map();
  let latestNotBefore = null;
  for (const c of r.data) {
    for (const n of String(c.name_value || '').split('\n')) {
      const name = n.trim().toLowerCase();
      if (!name) continue;
      if (name.startsWith('*.')) { wildcard++; continue; }
      if (name === domain || name.endsWith('.' + domain)) names.add(name);
    }
    const iss = (String(c.issuer_name || '').match(/O=([^,]+)/) || [])[1];
    if (iss) issuers.set(iss, (issuers.get(iss) || 0) + 1);
    if (c.not_before && (!latestNotBefore || c.not_before > latestNotBefore)) latestNotBefore = c.not_before;
  }
  const subdomains = [...names].filter((n) => n !== domain);
  const sensitive = subdomains.map((n) => ({ name: n, words: classifyName(n.slice(0, -(domain.length + 1))) })).filter((x) => x.words.length);
  return {
    domain,
    source,
    certificates: r.data.length,
    subdomainCount: subdomains.length,
    wildcardCertificates: wildcard,
    sensitiveCount: sensitive.length,
    sensitiveWords: [...new Set(sensitive.flatMap((s) => s.words))],
    // Les noms sont conservés dans les données brutes (usage interne / divulgation), jamais publiés.
    sensitiveNames: sensitive.map((s) => s.name).slice(0, 200),
    issuers: Object.fromEntries(issuers),
    latestNotBefore
  };
}

module.exports = { collectCt, classifyName };
