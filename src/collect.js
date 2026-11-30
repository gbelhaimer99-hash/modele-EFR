// Orchestration de la collecte d'une vague : une entité après l'autre (débit limité), données brutes en JSON.
const fs = require('fs');
const path = require('path');
const config = require('../config');
const { mapLimit, writeJson, log, splitDomain } = require('./util/common');
const { loadEntities } = require('./entities');
const { collectDns, parentSigned } = require('./collectors/dns');
const { collectCt } = require('./collectors/ct');
const { collectWeb } = require('./collectors/web');
const { collectNetwork } = require('./collectors/network');
const { collectIndexed } = require('./collectors/indexed');
const { collectLookalikes, dnsblCheck } = require('./collectors/threat');

const ALL_MODULES = ['dns', 'ct', 'web', 'network', 'indexed', 'threat'];

async function step(name, fn) {
  const t0 = Date.now();
  try { return await fn(); } catch (e) { return { error: `${name}: ${e.message || e}` }; } finally { log(`   ${name} (${Math.round((Date.now() - t0) / 1000)} s)`); }
}

async function collectEntity(e, modules, rawDir, force) {
  const file = path.join(rawDir, `${e.id}.json`);
  const existing = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : null;
  // À la reprise, on ne refait que les modules absents ou en erreur (interruption, coupure réseau…).
  const todo = force || !existing ? modules : modules.filter((m) => existing[m] === undefined || (existing[m] && existing[m].error));
  if (!todo.length) { log(`${e.id} déjà collecté, ignoré`); return; }
  const out = existing || { id: e.id, domaine: e.domaine, collecteLe: new Date().toISOString() };
  log(`${e.id} — ${e.nom} (${e.domaine})${existing ? ' — reprise : ' + todo.join(', ') : ''}`);

  if (todo.includes('dns')) {
    out.dns = await step('dns', () => collectDns(e.domaine));
    const { suffix } = splitDomain(e.domaine);
    out.parentZones = await step('zones parentes', async () => {
      const zones = [suffix];
      if (suffix.includes('.')) zones.push(suffix.split('.').slice(1).join('.'));
      const res = {};
      for (const z of zones) res[z] = await parentSigned(z);
      return res;
    });
  }
  if (todo.includes('ct')) out.ct = await step('transparence des certificats', () => collectCt(e.domaine));
  if (todo.includes('web')) out.web = await step('web', () => collectWeb(e.domaine));
  if (todo.includes('network') && out.dns && !out.dns.error) out.network = await step('réseau', () => collectNetwork(out.dns));
  if (todo.includes('indexed') && out.network && !out.network.error) out.indexed = await step('bases indexées', () => collectIndexed(out.network));
  if (todo.includes('threat')) {
    out.threat = await step('domaines sosies', () => collectLookalikes(e.domaine, Array.isArray(out.dns && out.dns.NS) ? out.dns.NS : []));
    if (config.dnsblZones.length && out.network && out.network.ips) {
      out.reputation = await step('réputation', async () => {
        const ips = [...new Set(Object.values(out.network.ips).flat().map((x) => x.ip))];
        const res = [];
        for (const ip of ips) res.push(await dnsblCheck(ip));
        return res;
      });
    }
  }
  out.misAJourLe = new Date().toISOString();
  writeJson(file, out);
}

// Contrôle préalable : si le DNS ou le HTTPS ne fonctionnent pas depuis ce poste, on s'arrête
// plutôt que d'enregistrer des absences qui n'en sont pas.
async function preflight() {
  const { resolver } = require('./collectors/dns');
  const { httpGet } = require('./util/common');
  try { await resolver.resolve4('www.iana.org'); await resolver.resolveTxt('google.com'); await resolver.resolveMx('google.com'); } catch (e) {
    throw new Error(`DNS indisponible depuis ce poste (mode ${config.dnsMode}, ${e.code || e.message}). Collecte annulée.`);
  }
  log(`Mode DNS : ${config.dnsMode}`);
  const r = await httpGet('https://www.iana.org/', { maxBytes: 10_000 });
  if (!r.status) throw new Error(`HTTPS indisponible depuis ce poste (${r.error}). Collecte annulée.`);
  const d = await httpGet(`${config.dohEndpoint}?name=iana.org&type=A`, { headers: { accept: 'application/dns-json' }, maxBytes: 10_000 });
  if (!d.ok) throw new Error('Service DNS-over-HTTPS injoignable (vérification DNSSEC impossible). Collecte annulée.');
}

async function runCollect({ wave = 1, only = null, modules = ALL_MODULES, force = false, strict = false } = {}) {
  await preflight();
  const { entities, skipped } = loadEntities(config.entitiesFile, { strict });
  const list = only ? entities.filter((e) => only.includes(e.id)) : entities;
  const rawDir = path.join(config.resultsDir, `vague-${wave}`, 'raw');
  fs.mkdirSync(rawDir, { recursive: true });
  writeJson(path.join(config.resultsDir, `vague-${wave}`, 'entites-ignorees.json'), skipped);
  log(`Vague ${wave} : ${list.length} entités à collecter, ${skipped.length} ignorées. Modules : ${modules.join(', ')}`);
  if (!process.env.CONTACT_EMAIL) log('ATTENTION : CONTACT_EMAIL non renseigné (il apparaît dans le User-Agent de chaque requête).');
  if (!config.shodanKey && modules.includes('indexed')) log('ATTENTION : SHODAN_API_KEY absente, les bases indexées seront ignorées.');
  await mapLimit(list, config.concurrency, (e) => collectEntity(e, modules, rawDir, force));

  // Bilan des erreurs : à vérifier (domaine mal saisi, site hors ligne…) avant de calculer les scores.
  const { writeCsv } = require('./util/common');
  const errors = [];
  for (const e of list) {
    const f = path.join(rawDir, `${e.id}.json`);
    if (!fs.existsSync(f)) { errors.push({ id: e.id, domaine: e.domaine, module: '*', erreur: 'aucune donnée' }); continue; }
    const raw = JSON.parse(fs.readFileSync(f, 'utf8'));
    for (const m of ALL_MODULES) if (raw[m] && raw[m].error) errors.push({ id: e.id, domaine: e.domaine, module: m, erreur: raw[m].error });
  }
  writeCsv(path.join(config.resultsDir, `vague-${wave}`, 'erreurs-collecte.csv'), errors, ['id', 'domaine', 'module', 'erreur']);
  log(`Collecte terminée. ${errors.length} erreur(s) -> erreurs-collecte.csv`);
}

module.exports = { runCollect, ALL_MODULES };
