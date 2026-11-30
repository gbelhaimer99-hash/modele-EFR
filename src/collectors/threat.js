// Dimension M : menace observée.
// 1) Domaines sosies : génération de variantes, puis simple résolution DNS (enregistré ou non). Aucune visite.
// 2) Listes de réputation DNS (optionnel, selon les conditions de chaque liste).
const config = require('../../config');
const { splitDomain } = require('../util/common');
const { resolver } = require('./dns');

const AZERTY = ['azertyuiop', 'qsdfghjklm', 'wxcvbn'];
const QWERTY = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
function neighbours(layouts) {
  const map = {};
  for (const rows of layouts) {
    rows.forEach((row, r) => {
      [...row].forEach((ch, c) => {
        const set = (map[ch] = map[ch] || new Set());
        for (const [dr, dc] of [[0, -1], [0, 1], [-1, 0], [1, 0], [-1, 1], [1, -1]]) {
          const rr = rows[r + dr];
          if (rr && rr[c + dc]) set.add(rr[c + dc]);
        }
      });
    });
  }
  return map;
}
const KEYS = neighbours([AZERTY, QWERTY]);
const HOMOGLYPHS = { o: ['0'], l: ['1', 'i'], i: ['1', 'l'], e: ['3'], a: ['4'], s: ['5'], m: ['rn'], w: ['vv'], g: ['q'], b: ['d'], d: ['b'] };

function variantsOfLabel(label) {
  const v = new Set();
  for (let i = 0; i < label.length; i++) {
    v.add(label.slice(0, i) + label.slice(i + 1)); // omission
    v.add(label.slice(0, i) + label[i] + label.slice(i)); // répétition
    if (i < label.length - 1) v.add(label.slice(0, i) + label[i + 1] + label[i] + label.slice(i + 2)); // inversion
    for (const k of KEYS[label[i]] || []) v.add(label.slice(0, i) + k + label.slice(i + 1)); // touche voisine
    for (const h of HOMOGLYPHS[label[i]] || []) v.add(label.slice(0, i) + h + label.slice(i + 1)); // homoglyphe
    if (i > 0) v.add(label.slice(0, i) + '-' + label.slice(i)); // tiret
  }
  v.delete(label);
  return [...v].filter((x) => x.length >= 2 && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(x));
}

function generateCandidates(domain, { tlds = config.typosquat.tlds, keywords = config.typosquat.keywords, max = config.typosquat.maxCandidates } = {}) {
  const { label, suffix, registrable } = splitDomain(domain);
  const out = new Map(); // nom -> technique
  const add = (name, tech) => { if (name !== registrable && !out.has(name)) out.set(name, tech); };
  // Changement d'extension (le même nom sous une autre extension).
  for (const t of tlds) add(`${label}.${t}`, 'extension');
  // Pour les domaines gouvernementaux : label-gov.ma, labelgov.ma.
  if (suffix === 'gov.ma') { add(`${label}-gov.ma`, 'gouvernemental'); add(`${label}gov.ma`, 'gouvernemental'); add(`gov-${label}.ma`, 'gouvernemental'); }
  // Fautes de frappe sur le nom, sous l'extension d'origine et en .com. Pas pour les sigles courts
  // (moins de 5 caractères) : leurs variantes (ex. « tgr » -> « tg », « tgt ») sont surtout des domaines légitimes de tiers.
  if (label.length >= 5) for (const v of variantsOfLabel(label)) { add(`${v}.${suffix}`, 'typo'); add(`${v}.com`, 'typo'); }
  // Combinaisons avec des mots du hameçonnage (combosquatting).
  for (const k of keywords) for (const t of ['ma', 'com']) { add(`${label}-${k}.${t}`, 'combo'); add(`${k}-${label}.${t}`, 'combo'); }
  return [...out.entries()].slice(0, max).map(([name, technique]) => ({ name, technique }));
}

async function exists(name) {
  // Un domaine enregistré a des serveurs de noms ; on tente NS puis A.
  try { const ns = await resolver.resolveNs(name); if (ns.length) return { registered: true, ns }; } catch (e) { if (e.code === 'ENOTFOUND') return { registered: false }; }
  try { const a = await resolver.resolve4(name); return { registered: a.length > 0, a }; } catch (e) { return { registered: false }; }
}

// Contrôle : un résolveur qui répond pour des noms inexistants (réécriture NXDOMAIN) fausserait tout.
let hijackChecked = null;
async function resolverRewritesNxdomain() {
  if (hijackChecked !== null) return hijackChecked;
  const probe = `ctrl-${Math.random().toString(36).slice(2, 12)}-${Date.now().toString(36)}.com`;
  const r = await exists(probe);
  hijackChecked = r.registered;
  return hijackChecked;
}

async function collectLookalikes(domain, legitNs = []) {
  if (await resolverRewritesNxdomain()) {
    return { domain, error: 'le résolveur DNS répond pour des domaines inexistants (réécriture) : mesure des sosies impossible' };
  }
  const candidates = generateCandidates(domain);
  const legitProviders = new Set((legitNs || []).map((n) => n.toLowerCase().split('.').slice(-2).join('.')));
  const found = [];
  for (const c of candidates) {
    const r = await exists(c.name);
    if (!r.registered) continue;
    let mx = [];
    try { mx = await resolver.resolveMx(c.name); } catch (_) {}
    let a = r.a || [];
    if (!a.length) { try { a = await resolver.resolve4(c.name); } catch (_) {} }
    const providers = (r.ns || []).map((n) => n.toLowerCase().split('.').slice(-2).join('.'));
    found.push({
      ...c,
      hasA: a.length > 0,
      hasMx: mx.length > 0,
      // Heuristique d'enregistrement défensif : mêmes serveurs de noms que le domaine légitime.
      probablyDefensive: providers.length > 0 && providers.every((p) => legitProviders.has(p))
    });
  }
  return {
    domain,
    candidatesTested: candidates.length,
    registered: found.length,
    nonDefensive: found.filter((f) => !f.probablyDefensive).length,
    nonDefensiveWithMx: found.filter((f) => !f.probablyDefensive && f.hasMx).length,
    // Noms gardés en interne pour la divulgation coordonnée ; jamais publiés par entité.
    list: found
  };
}

async function dnsblCheck(ip) {
  if (!config.dnsblZones.length) return { ip, skipped: true };
  const rev = ip.split('.').reverse().join('.');
  const listed = [];
  for (const zone of config.dnsblZones) {
    try { const r = await resolver.resolve4(`${rev}.${zone}`); if (r.some((x) => x.startsWith('127.0.0.') || x.startsWith('127.0.1.'))) listed.push(zone); } catch (_) {}
  }
  return { ip, listed };
}

module.exports = { generateCandidates, variantsOfLabel, collectLookalikes, dnsblCheck };
