// Enrichissement des CVE observées (catalogue KEV de la CISA, score EPSS de FIRST), une fois la collecte finie.
// Produit vulns-enrichies.json, lu par « score » pour les indicateurs v_kev et v_epss_max.
const fs = require('fs');
const path = require('path');
const config = require('../../config');
const { httpJson, readJson, writeJson, log } = require('../util/common');

async function runEnrich({ wave = 1 } = {}) {
  const dir = path.join(config.resultsDir, `vague-${wave}`);
  const cves = new Set();
  for (const f of fs.readdirSync(path.join(dir, 'raw')).filter((x) => x.endsWith('.json'))) {
    const raw = readJson(path.join(dir, 'raw', f));
    for (const h of ((raw.indexed && raw.indexed.hosts) || [])) for (const c of (h.vulns || [])) cves.add(c);
  }
  const list = [...cves];
  log(`${list.length} CVE distinctes à enrichir`);
  const kevR = await httpJson('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', { timeoutMs: 60000, maxBytes: 20_000_000, retries: 2 });
  if (!kevR.ok) throw new Error('Catalogue KEV injoignable : ' + (kevR.error || kevR.status));
  const kev = new Set((kevR.data.vulnerabilities || []).map((v) => v.cveID));
  const out = {};
  for (let i = 0; i < list.length; i += 80) {
    const batch = list.slice(i, i + 80);
    const r = await httpJson(`https://api.first.org/data/v1/epss?cve=${batch.join(',')}`, { throttleKey: 'epss', retries: 2 });
    const scores = {};
    if (r.ok) for (const row of r.data.data || []) scores[row.cve] = Number(row.epss);
    for (const c of batch) out[c] = { kev: kev.has(c), epss: scores[c] ?? null };
  }
  writeJson(path.join(dir, 'vulns-enrichies.json'), { date: new Date().toISOString(), kevVersion: kevR.data.catalogVersion || null, cves: out });
  log(`Enrichissement écrit (${Object.values(out).filter((x) => x.kev).length} CVE présentes au catalogue KEV).`);
}

module.exports = { runEnrich };
