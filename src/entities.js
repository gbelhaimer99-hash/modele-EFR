// Lecture du référentiel exporté depuis la Sheet (onglet « Entités », téléchargé en CSV).
const fs = require('fs');
const { readCsv } = require('./util/common');

const norm = (s) => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().trim();

function pick(row, ...prefixes) {
  const keys = Object.keys(row);
  for (const p of prefixes) {
    const k = keys.find((key) => norm(key).startsWith(norm(p)));
    if (k !== undefined) return row[k];
  }
  return '';
}

function loadEntities(file, { strict = false } = {}) {
  const rows = readCsv(file);
  const entities = [];
  const skipped = [];
  for (const r of rows) {
    const e = {
      id: pick(r, 'ID'),
      groupe: pick(r, 'Groupe'),
      secteur: pick(r, 'Secteur'),
      sousSecteur: pick(r, 'Sous-secteur'),
      nom: pick(r, 'Entit'),
      statut: pick(r, 'Statut'),
      regulateur: pick(r, 'Regulateur'),
      criticite: Number(pick(r, 'Score')) || null,
      decision: pick(r, 'Decision'),
      motifExclusion: pick(r, "Motif d'exclusion", 'Motif'),
      domaines: String(pick(r, 'Domaine')).split(/[;,\s]+/).map((d) => d.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/^www\./, '')).filter(Boolean)
    };
    if (!e.id) continue;
    if (e.motifExclusion) { skipped.push({ id: e.id, raison: 'exclu : ' + e.motifExclusion }); continue; }
    if (norm(e.decision) === 'non retenu') { skipped.push({ id: e.id, raison: 'non retenu' }); continue; }
    if (strict && !['inclus', 'temoin'].includes(norm(e.decision))) { skipped.push({ id: e.id, raison: 'decision : ' + e.decision }); continue; }
    if (!e.domaines.length) { skipped.push({ id: e.id, raison: 'domaine principal manquant' }); continue; }
    e.domaine = e.domaines[0];
    entities.push(e);
  }
  return { entities, skipped };
}

// Relevés manuels : incidents publics, défacements, documents indexés (comptages), etc.
function loadManual(file) {
  if (!fs.existsSync(file)) return {};
  const out = {};
  for (const r of readCsv(file)) {
    const id = pick(r, 'ID');
    if (!id) continue;
    const num = (k) => { const v = pick(r, k); return v === '' ? null : Number(v); };
    out[id] = {
      incidents: num('incidents'),
      defacements: num('defacements'),
      documentsIndexes: num('documents_indexes'),
      metadonneesLogiciels: num('metadonnees_logiciels'),
      repertoiresOuverts: num('repertoires_ouverts'),
      pagesErreur: num('pages_erreur')
    };
  }
  return out;
}

module.exports = { loadEntities, loadManual };
