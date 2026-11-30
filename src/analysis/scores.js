// Calcul des scores par dimension et des trois indices : IEG (exposition globale), IF (fragilité), RE (risque d'exposition).
const fs = require('fs');
const path = require('path');
const config = require('../../config');
const { readJson, writeCsv, writeJson, log } = require('../util/common');
const { loadEntities, loadManual } = require('../entities');
const { META, computeIndicators, providersOf } = require('./indicators');

const DIMS = ['E', 'V', 'M', 'I', 'D', 'G'];
const mean = (xs) => { const v = xs.filter((x) => x != null && !Number.isNaN(x)); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; };

function dimensionScores(ind) {
  const out = {};
  for (const d of DIMS) out[d] = mean(Object.entries(ind).filter(([k]) => META[k] && META[k].dim === d && !META[k].exclu).map(([, v]) => v));
  return out;
}

function weighted(dims, weights) {
  let num = 0; let den = 0;
  for (const [d, w] of Object.entries(weights)) if (dims[d] != null) { num += w * dims[d]; den += w; }
  return den ? (100 * num) / den : null;
}

function componentScores(ind, flags) {
  const comps = { entite: [], fournisseur: [], ecosysteme: [] };
  for (const [k, v] of Object.entries(ind)) {
    if (v == null || !META[k] || META[k].exclu) continue;
    let c = META[k].comp;
    if (c === 'variable') c = flags.dnssec_composante || 'entite';
    comps[c].push(v);
  }
  return Object.fromEntries(Object.entries(comps).map(([c, xs]) => [c, mean(xs) == null ? null : 100 * mean(xs)]));
}

function runScore({ wave = 1, weights = config.weights, extra = null } = {}) {
  const dir = path.join(config.resultsDir, `vague-${wave}`);
  const rawDir = path.join(dir, 'raw');
  // Indicateurs calculés au niveau de la population (concentration, remédiation), s'ils existent déjà.
  const popFile = path.join(dir, 'indicateurs-population.json');
  if (!extra) extra = fs.existsSync(popFile) ? readJson(popFile) : {};
  const { entities } = loadEntities(config.entitiesFile);
  const byId = Object.fromEntries(entities.map((e) => [e.id, e]));
  const manual = loadManual(config.manualFile);
  const enrichFile = path.join(dir, 'vulns-enrichies.json');
  const vulnInfo = fs.existsSync(enrichFile) ? readJson(enrichFile).cves : null;
  if (!vulnInfo) log('Note : vulns-enrichies.json absent — lancer « enrich » pour calculer v_kev et v_epss_max.');
  // Verdicts humains sur les domaines sosies (s'ils existent) : seuls « malveillant » et « suspect » comptent.
  const reviewed = {};
  let reviewLoaded = false;
  const reviewFile = path.join(path.dirname(config.manualFile), 'sosies-verifies.csv');
  if (fs.existsSync(reviewFile)) {
    reviewLoaded = true;
    for (const r of require('../util/common').readCsv(reviewFile)) {
      const v = String(r.verdict || '').toLowerCase().trim();
      const cur = (reviewed[r.id] = reviewed[r.id] || { suspects: 0, suspectsMx: 0 });
      if (['malveillant', 'suspect'].includes(v)) { cur.suspects++; if (String(r.recoit_emails) === '1') cur.suspectsMx++; }
    }
  }
  const rows = [];
  const providers = [];
  for (const f of fs.readdirSync(rawDir).filter((x) => x.endsWith('.json'))) {
    const raw = readJson(path.join(rawDir, f));
    const e = byId[raw.id];
    if (!e) continue;
    const { indicators, flags } = computeIndicators(raw, manual[raw.id] || {}, vulnInfo);
    Object.assign(indicators, (extra[raw.id] || {})); // indicateurs calculés ailleurs (concentration, remédiation)
    // Une fois les verdicts saisis, toute entité dont la mesure des sosies a abouti reçoit une valeur (0 si aucun suspect).
    if (reviewLoaded && raw.threat && !raw.threat.error) {
      const rv = reviewed[raw.id] || { suspects: 0, suspectsMx: 0 };
      indicators.m_sosies = Math.min(1, rv.suspects / 5);
      indicators.m_sosies_mx = Math.min(1, rv.suspectsMx / 2);
    }
    const dims = dimensionScores(indicators);
    const IEG = weighted(dims, weights.IEG);
    const IF = weighted(dims, weights.IF);
    const crit = e.criticite != null ? e.criticite / 18 : null;
    const RE = IF != null && crit != null ? IF * crit : null;
    const critiques = Object.entries(indicators).filter(([k, v]) => META[k] && META[k].critique && v >= 0.5).map(([k]) => k);
    rows.push({
      id: e.id, groupe: e.groupe, secteur: e.secteur, statut: e.statut, regulateur: e.regulateur, criticite: e.criticite,
      ...Object.fromEntries(DIMS.map((d) => [`score_${d}`, dims[d] == null ? '' : +(100 * dims[d]).toFixed(1)])),
      IEG: IEG == null ? '' : +IEG.toFixed(1), IF: IF == null ? '' : +IF.toFixed(1), RE: RE == null ? '' : +RE.toFixed(1),
      ...Object.fromEntries(Object.entries(componentScores(indicators, flags)).map(([c, v]) => [`part_${c}`, v == null ? '' : +v.toFixed(1)])),
      nb_fragilites_critiques: critiques.length,
      fragilites_critiques: critiques.join(' ; '),
      dnssec_composante: flags.dnssec_composante || '',
      page_controle_antirobots: flags.page_controle_antirobots ? 1 : 0,
      adresses_mutualisees: flags.adresses_mutualisees || 0,
      cve_attribuees: flags.cve_attribuees ?? '',
      sosies_bruts_non_verifies: flags.sosies_bruts ?? '',
      ...Object.fromEntries(Object.keys(META).map((k) => [k, indicators[k] == null ? '' : +Number(indicators[k]).toFixed(3)]))
    });
    providers.push({ id: e.id, groupe: e.groupe, secteur: e.secteur, ...providersOf(raw) });
  }
  rows.sort((a, b) => a.id.localeCompare(b.id));
  writeCsv(path.join(dir, 'indicateurs-et-scores.csv'), rows);
  writeCsv(path.join(dir, 'fournisseurs.csv'), providers);
  writeJson(path.join(dir, 'dictionnaire-indicateurs.json'), META);
  log(`Scores calculés pour ${rows.length} entités -> ${path.join(dir, 'indicateurs-et-scores.csv')}`);
  return { rows, providers };
}

module.exports = { runScore, dimensionScores, weighted, DIMS };
