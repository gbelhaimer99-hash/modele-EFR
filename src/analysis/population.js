// Analyses au niveau de la population : dépendances partagées (HHI, points uniques de défaillance),
// remédiation entre deux vagues, exports agrégés anonymisés, et liste confidentielle pour la divulgation coordonnée.
const fs = require('fs');
const path = require('path');
const config = require('../../config');
const { readCsv, readJson, writeCsv, writeJson, log } = require('../util/common');
const { META } = require('./indicators');

const dirOf = (wave) => path.join(config.resultsDir, `vague-${wave}`);
const popFile = (wave) => path.join(dirOf(wave), 'indicateurs-population.json');
const mergePop = (wave, data) => {
  const f = popFile(wave);
  const cur = fs.existsSync(f) ? readJson(f) : {};
  for (const [id, v] of Object.entries(data)) cur[id] = { ...(cur[id] || {}), ...v };
  writeJson(f, cur);
};
const isVital = (r) => r.groupe === 'A' || r.groupe === 'B';
const num = (v) => (v === '' || v == null ? null : Number(v));
const median = (xs) => { const v = xs.filter((x) => x != null).sort((a, b) => a - b); if (!v.length) return null; const m = Math.floor(v.length / 2); return v.length % 2 ? v[m] : (v[m - 1] + v[m]) / 2; };
const mean = (xs) => { const v = xs.filter((x) => x != null); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; };
const r1 = (x) => (x == null ? '' : +x.toFixed(1));

// Indice de Herfindahl-Hirschman (0 = dispersé, 10 000 = un seul fournisseur).
function hhi(values) {
  const counts = new Map();
  for (const v of values) if (v) counts.set(v, (counts.get(v) || 0) + 1);
  const total = [...counts.values()].reduce((a, b) => a + b, 0);
  if (!total) return { hhi: null, total: 0, top: [] };
  const shares = [...counts.entries()].map(([k, c]) => [k, c / total]).sort((a, b) => b[1] - a[1]);
  return { hhi: Math.round(shares.reduce((s, [, p]) => s + (100 * p) ** 2, 0)), total, top: shares.slice(0, 5) };
}

function runDependencies({ wave = 1 } = {}) {
  const prov = readCsv(path.join(dirOf(wave), 'fournisseurs.csv')).filter(isVital);
  const layers = ['dns', 'messagerie', 'hebergement_web', 'hebergement_messagerie', 'pays_web'];
  const summary = [];
  const shareOf = {};
  for (const layer of layers) {
    const h = hhi(prov.map((p) => p[layer]));
    shareOf[layer] = Object.fromEntries(h.top.map(([k, s]) => [k, s]));
    // Les fournisseurs sont des acteurs commerciaux, pas les entités étudiées : on peut les nommer dans les résultats.
    summary.push({
      couche: layer, entites_renseignees: h.total, HHI: h.hhi ?? '',
      fournisseur_1: h.top[0] ? h.top[0][0] : '', part_1: h.top[0] ? r1(100 * h.top[0][1]) : '',
      fournisseur_2: h.top[1] ? h.top[1][0] : '', part_2: h.top[1] ? r1(100 * h.top[1][1]) : '',
      fournisseur_3: h.top[2] ? h.top[2][0] : '', part_3: h.top[2] ? r1(100 * h.top[2][1]) : '',
      // Simulation : part des entités vitales touchées par la défaillance du premier fournisseur.
      defaillance_fournisseur_1_pct: h.top[0] ? r1(100 * h.top[0][1]) : ''
    });
  }
  // Indicateur individuel : l'entité dépend-elle d'un fournisseur partagé par une grande part des entités vitales ?
  const perEntity = {};
  for (const p of prov) {
    const shares = ['dns', 'messagerie', 'hebergement_web'].map((l) => (p[l] && shareOf[l][p[l]]) || 0);
    perEntity[p.id] = { d_concentration: Math.min(1, Math.max(...shares) / 0.2) }; // 20 % ou plus des entités vitales -> 1
  }
  mergePop(wave, perEntity);
  writeCsv(path.join(dirOf(wave), 'publication', 'dependances-concentration.csv'), summary);
  // Liste des arêtes entité -> fournisseur, pour une analyse de réseau (Gephi, NetworkX). Usage interne.
  const edges = prov.flatMap((p) => layers.filter((l) => l !== 'pays_web' && p[l]).map((l) => ({ source: p.id, cible: p[l], couche: l, secteur: p.secteur })));
  writeCsv(path.join(dirOf(wave), 'confidentiel', 'graphe-dependances.csv'), edges);
  log('Dépendances calculées. Relancez « score » pour intégrer d_concentration.');
  return summary;
}

// Remédiation : part des faiblesses de la vague 1 (contrôlées par l'entité) encore présentes en vague 2.
const REMEDIABLE = Object.keys(META).filter((k) => META[k].comp === 'entite' && (k.startsWith('v_') || k === 'g_security_txt' || k === 'e_services_sensibles' || k === 'e_noms_sensibles'));
function runCompare({ from = 1, to = 2 } = {}) {
  const a = Object.fromEntries(readCsv(path.join(dirOf(from), 'indicateurs-et-scores.csv')).map((r) => [r.id, r]));
  const b = Object.fromEntries(readCsv(path.join(dirOf(to), 'indicateurs-et-scores.csv')).map((r) => [r.id, r]));
  const perEntity = {};
  const rows = [];
  for (const id of Object.keys(a)) {
    if (!b[id]) continue;
    const issues = REMEDIABLE.filter((k) => num(a[id][k]) != null && num(a[id][k]) >= 0.5 && num(b[id][k]) != null);
    const fixed = issues.filter((k) => num(b[id][k]) < 0.5);
    const g = issues.length ? 1 - fixed.length / issues.length : 0;
    perEntity[id] = { g_remediation: g };
    rows.push({ id, secteur: a[id].secteur, groupe: a[id].groupe, faiblesses_vague1: issues.length, corrigees_vague2: fixed.length, taux_correction: issues.length ? r1(100 * fixed.length / issues.length) : '' });
  }
  mergePop(to, perEntity);
  writeCsv(path.join(dirOf(to), 'confidentiel', 'remediation-par-entite.csv'), rows);
  log(`Comparaison vague ${from} -> ${to} faite. Relancez « score --wave ${to} » pour intégrer g_remediation.`);
  return rows;
}

// Exports publiables : uniquement des agrégats, avec suppression des cellules de moins de 3 entités.
function runAggregate({ wave = 1, minCell = 3 } = {}) {
  const rows = readCsv(path.join(dirOf(wave), 'indicateurs-et-scores.csv'));
  const out = path.join(dirOf(wave), 'publication');
  const groupBy = (keyFn, label) => {
    const groups = new Map();
    for (const r of rows) { const k = keyFn(r); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(r); }
    const res = [];
    for (const [k, list] of groups) {
      const masked = list.length < minCell;
      const col = (c) => list.map((r) => num(r[c]));
      res.push({
        [label]: k, n: list.length,
        IEG_moyenne: masked ? 'masqué' : r1(mean(col('IEG'))), IEG_mediane: masked ? 'masqué' : r1(median(col('IEG'))),
        IF_moyenne: masked ? 'masqué' : r1(mean(col('IF'))), IF_mediane: masked ? 'masqué' : r1(median(col('IF'))),
        RE_moyenne: masked ? 'masqué' : r1(mean(col('RE'))),
        ...Object.fromEntries(['E', 'V', 'M', 'I', 'D', 'G'].map((d) => [`score_${d}`, masked ? 'masqué' : r1(mean(col(`score_${d}`)))])),
        part_avec_fragilite_critique_pct: masked ? 'masqué' : r1(100 * list.filter((r) => num(r.nb_fragilites_critiques) > 0).length / list.length)
      });
    }
    return res.sort((x, y) => String(x[label]).localeCompare(String(y[label])));
  };
  writeCsv(path.join(out, 'agregat-par-secteur.csv'), groupBy((r) => r.secteur, 'secteur'));
  writeCsv(path.join(out, 'agregat-par-statut.csv'), groupBy((r) => r.statut, 'statut'));
  writeCsv(path.join(out, 'agregat-par-groupe.csv'), groupBy((r) => (isVital(r) ? 'Vital (A+B)' : 'Témoin (C)'), 'groupe'));
  writeCsv(path.join(out, 'agregat-double-regulation.csv'), groupBy((r) => (!isVital(r) ? 'Témoin' : (r.regulateur && r.regulateur !== '—' ? 'Régulateur sectoriel en plus' : 'Loi 05-20 seule')), 'regulation'));

  // Prévalence de chaque indicateur (part des entités où il vaut au moins 0,5), vitales contre témoins.
  const prev = Object.keys(META).map((k) => {
    const calc = (list) => { const v = list.map((r) => num(r[k])).filter((x) => x != null); return v.length ? r1(100 * v.filter((x) => x >= 0.5).length / v.length) : ''; };
    return { indicateur: k, dimension: META[k].dim, libelle: META[k].label, vitales_pct: calc(rows.filter(isVital)), temoins_pct: calc(rows.filter((r) => !isVital(r))) };
  });
  writeCsv(path.join(out, 'prevalence-indicateurs.csv'), prev);

  // Matrice criticité x fragilité (seuils : médianes des entités vitales).
  const vital = rows.filter(isVital).filter((r) => num(r.IF) != null && num(r.criticite) != null);
  const ifMed = median(vital.map((r) => num(r.IF)));
  const critMed = median(vital.map((r) => num(r.criticite)));
  const cell = (r) => `${num(r.criticite) >= critMed ? 'Criticité forte' : 'Criticité faible'} / ${num(r.IF) >= ifMed ? 'Fragilité forte' : 'Fragilité faible'}`;
  const matrix = new Map();
  for (const r of vital) { const c = cell(r); const m = matrix.get(c) || { n: 0, secteurs: new Map() }; m.n++; m.secteurs.set(r.secteur, (m.secteurs.get(r.secteur) || 0) + 1); matrix.set(c, m); }
  writeCsv(path.join(out, 'matrice-criticite-fragilite.csv'), [...matrix.entries()].map(([c, m]) => ({
    quadrant: c, n: m.n, seuil_IF: r1(ifMed), seuil_criticite: r1(critMed),
    secteurs: [...m.secteurs.entries()].filter(([, n]) => n >= minCell).map(([s, n]) => `${s} (${n})`).join(' ; ')
  })));
  log(`Exports agrégés écrits dans ${out}`);
}

// Liste confidentielle des constats critiques par entité, à transmettre au maCERT avant la soumission.
function runDisclosure({ wave = 1 } = {}) {
  const rawDir = path.join(dirOf(wave), 'raw');
  const scores = Object.fromEntries(readCsv(path.join(dirOf(wave), 'indicateurs-et-scores.csv')).map((r) => [r.id, r]));
  const rows = [];
  for (const f of fs.readdirSync(rawDir).filter((x) => x.endsWith('.json'))) {
    const raw = readJson(path.join(rawDir, f));
    const s = scores[raw.id];
    if (!s || !Number(s.nb_fragilites_critiques)) continue;
    const details = [];
    if (s.fragilites_critiques.includes('v_kev') && raw.indexed) details.push('CVE exploitées (KEV) visibles sur des adresses de l\'entité');
    if (s.fragilites_critiques.includes('v_tls_invalide')) details.push('certificat invalide ou expiré');
    if (s.fragilites_critiques.includes('v_tls_ancien')) details.push('protocole TLS obsolète négocié');
    if (s.fragilites_critiques.includes('v_dmarc')) details.push('politique DMARC absente ou non contraignante (usurpation d\'e-mails facilitée)');
    if (s.fragilites_critiques.includes('m_sosies_mx') && raw.threat) details.push('domaines sosies capables de recevoir des e-mails : ' + raw.threat.list.filter((x) => !x.probablyDefensive && x.hasMx).map((x) => x.name).join(', '));
    rows.push({ id: raw.id, domaine: raw.domaine, constats: details.join(' | '), date_collecte: raw.collecteLe });
  }
  writeCsv(path.join(dirOf(wave), 'confidentiel', 'divulgation-maCERT.csv'), rows);
  log(`${rows.length} entités avec constats critiques -> confidentiel/divulgation-maCERT.csv (NE PAS PUBLIER)`);
}

// Domaines sosies à vérifier à la main (validation humaine contre les faux positifs).
// Le chercheur remplit la colonne « verdict » : malveillant | suspect | parking | tiers_legitime | defensif,
// puis enregistre le fichier sous data/sosies-verifies.csv ; « score » ne compte alors que malveillant et suspect.
function runLookalikeExport({ wave = 1 } = {}) {
  const rawDir = path.join(dirOf(wave), 'raw');
  // Domaines des autres entités de l'échantillon : un « sosie » qui en fait partie est une entité sœur, pas une menace.
  const { loadEntities } = require('../entities');
  const sampleDomains = new Set(loadEntities(config.entitiesFile).entities.flatMap((e) => e.domaines));
  const rows = [];
  for (const f of fs.readdirSync(rawDir).filter((x) => x.endsWith('.json'))) {
    const raw = readJson(path.join(rawDir, f));
    for (const s of ((raw.threat && raw.threat.list) || [])) {
      let verdict = '';
      let priorite = 'basse';
      if (s.probablyDefensive) verdict = 'defensif';
      else if (sampleDomains.has(s.name)) verdict = 'tiers_legitime';
      // Priorité haute : espace de noms marocain (.ma, .co.ma…), là où l'usurpation vise le public marocain.
      else if (/\.ma$/.test(s.name)) priorite = 'haute';
      rows.push({ priorite, id: raw.id, domaine_legitime: raw.domaine, sosie: s.name, technique: s.technique, resout_adresse: s.hasA ? 1 : 0, recoit_emails: s.hasMx ? 1 : 0, defensif_presume: s.probablyDefensive ? 1 : 0, verdict });
    }
  }
  rows.sort((a, b) => (a.priorite === b.priorite ? a.id.localeCompare(b.id) : a.priorite === 'haute' ? -1 : 1));
  writeCsv(path.join(dirOf(wave), 'confidentiel', 'sosies-a-verifier.csv'), rows,
    ['priorite', 'id', 'domaine_legitime', 'sosie', 'technique', 'resout_adresse', 'recoit_emails', 'defensif_presume', 'verdict']);
  const high = rows.filter((r) => r.priorite === 'haute' && !r.verdict).length;
  log(`${rows.length} sosies relevés, dont ${high} de priorité haute à vérifier -> confidentiel/sosies-a-verifier.csv`);
  log('Remplir « verdict » pour les lignes de priorité haute, puis enregistrer sous data/sosies-verifies.csv.');
}

module.exports = { runDependencies, runCompare, runAggregate, runDisclosure, runLookalikeExport, hhi };
