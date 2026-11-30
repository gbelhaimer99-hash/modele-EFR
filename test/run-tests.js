// Tests hors ligne : parseurs, générateur de domaines sosies, indicateurs, scores et exports sur des données fictives.
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'expo-'));
process.env.RESULTS_DIR = path.join(tmp, 'results');
process.env.ENTITIES_FILE = path.join(tmp, 'entites.csv');
process.env.MANUAL_FILE = path.join(tmp, 'releves.csv');

const { parseSpf, parseDmarc } = require('../src/collectors/dns');
const { generateCandidates, variantsOfLabel } = require('../src/collectors/threat');
const { classifyName } = require('../src/collectors/ct');
const { registrableDomain, splitDomain } = require('../src/util/common');
const { computeIndicators } = require('../src/analysis/indicators');
const { runScore } = require('../src/analysis/scores');
const { runDependencies, runAggregate, runDisclosure, runCompare, hhi } = require('../src/analysis/population');
const { loadEntities } = require('../src/entities');

let n = 0;
const t = (name, fn) => { fn(); n++; console.log('ok -', name); };

t('SPF', () => {
  assert.deepStrictEqual(parseSpf([]), { present: false });
  assert.strictEqual(parseSpf(['v=spf1 include:_spf.google.com -all']).all, '-');
  assert.strictEqual(parseSpf(['v=spf1 a mx ~all']).all, '~');
  assert.strictEqual(parseSpf(['v=spf1 a', 'v=spf1 mx']).multiple, true);
});
t('DMARC', () => {
  const d = parseDmarc(['v=DMARC1; p=quarantine; rua=mailto:x@y.ma; pct=50']);
  assert.strictEqual(d.p, 'quarantine'); assert.strictEqual(d.pct, 50); assert.strictEqual(d.rua, true);
  assert.strictEqual(parseDmarc(['autre']).present, false);
});
t('domaine enregistrable', () => {
  assert.strictEqual(registrableDomain('ns1.ovh.net'), 'ovh.net');
  assert.strictEqual(registrableDomain('portail.tgr.gov.ma'), 'tgr.gov.ma');
  assert.deepStrictEqual(splitDomain('tgr.gov.ma'), { label: 'tgr', suffix: 'gov.ma', registrable: 'tgr.gov.ma' });
});
t('domaines sosies', () => {
  const v = variantsOfLabel('oncf');
  assert(v.includes('onf') && v.includes('oncff') && v.includes('ocnf') && v.includes('0ncf'));
  const c = generateCandidates('tgr.gov.ma', { max: 1000 });
  const names = c.map((x) => x.name);
  assert(names.includes('tgr.ma') && names.includes('tgr-gov.ma') && names.includes('tgr-paiement.ma'));
  assert(!names.includes('tgr.gov.ma'));
  // Sigles courts : pas de variantes de frappe ; noms longs : oui.
  assert(!generateCandidates('oncf.ma', { max: 1000 }).some((x) => x.name === 'onf.ma'));
  assert(generateCandidates('masen.ma', { max: 1000 }).some((x) => x.name === 'masn.ma'));
});
t('sous-domaines sensibles', () => {
  assert.deepStrictEqual(classifyName('vpn'), ['vpn']);
  assert(classifyName('preprod-api').includes('preprod'));
  assert.strictEqual(classifyName('www').length, 0);
});
t('HHI', () => {
  assert.strictEqual(hhi(['a', 'a', 'a', 'a']).hhi, 10000);
  assert.strictEqual(hhi(['a', 'b', 'c', 'd']).hhi, 2500);
});

// Jeu de données fictif complet.
fs.writeFileSync(process.env.ENTITIES_FILE,
  'ID,Groupe,Secteur,Sous-secteur,Entité,Statut,Régulateur additionnel,C1 Non-substituabilité,C2 Population,C3 Poids systémique,C4 Interdépendance,C5 Données sensibles,C6 Régulation sectorielle,Score (/18),Décision,Motif d\'exclusion,Source de sélection,Domaine principal,À vérifier\n' +
  'X001,A,Énergie,s,Entité A,Public,—,3,3,3,3,2,0,14,Inclus,,src,alpha.ma,\n' +
  'X002,B,Énergie,s,Entité B,Privé,ANRE,2,3,2,3,1,3,14,Inclus,,src,beta.ma,\n' +
  'X003,A,Énergie,s,Entité C,Public,—,3,2,2,2,2,0,11,Inclus,,src,gamma.gov.ma,\n' +
  'X004,B,Énergie,s,Entité exclue,Privé,—,,,,,,,,Exclu,Conflit,src,delta.ma,\n' +
  'T001,C,Hors secteurs vitaux,s,Témoin,Privé,AMMC,,,,,,,,Témoin,,src,temoin.ma,\n');
fs.writeFileSync(process.env.MANUAL_FILE, 'ID,incidents,defacements,documents_indexes,metadonnees_logiciels,repertoires_ouverts,pages_erreur\nX001,1,0,120,1,0,0\n');

const ip = (x, country, rpki, ixp, asn = 1) => ({ ip: x, asn, holder: 'HEB' + asn, country, rpki, presentAtMoroccanIxp: ixp });
function fakeRaw(id, domain, opts) {
  return {
    id, domaine: domain, collecteLe: '2026-12-01T00:00:00Z',
    dns: {
      domain, A: ['1.1.1.1'], wwwA: [], NS: opts.ns, MX: [{ exchange: opts.mx, priority: 10 }],
      spf: parseSpf(opts.spf), dmarc: parseDmarc(opts.dmarc), mtaSts: { present: false },
      dnssec: { dsPresent: false, validated: false }
    },
    parentZones: { ma: { dsInParent: false, dnskeyPresent: false } },
    ct: { subdomainCount: opts.sub, sensitiveCount: opts.sens },
    web: {
      domain, mainHost: domain, httpRedirectsToHttps: opts.redirect,
      tls: { apex: { reachable: true, authorized: opts.certOk, protocol: opts.tls, daysLeft: 90 } },
      http: { headersPresent: { 'strict-transport-security': opts.hsts }, versionDisclosure: opts.versions, privacyMention: opts.privacy },
      securityTxt: { present: false }
    },
    network: { domain, ips: { web: [opts.webIp], mail: [], dns: [] } },
    indexed: { hosts: [{ ip: '1.1.1.1' }], cveCount: opts.cve, kevCount: opts.kev, epssMax: opts.epss, sensitiveServices: [], cves: [] },
    threat: { nonDefensive: opts.look, nonDefensiveWithMx: opts.lookMx, list: opts.lookMx ? [{ name: 'faux-' + domain, hasMx: true, probablyDefensive: false }] : [] }
  };
}
const raws = [
  fakeRaw('X001', 'alpha.ma', { ns: ['ns1.ovh.net', 'ns2.ovh.net'], mx: 'mx.ovh.net', spf: ['v=spf1 ~all'], dmarc: [], sub: 300, sens: 6, redirect: false, certOk: false, tls: 'TLSv1.2', hsts: false, versions: ['server: Apache/2.4.1'], privacy: false, webIp: ip('1.1.1.1', 'FR', 'unknown', false, 16276), cve: 8, kev: 1, epss: 0.9, look: 3, lookMx: 1 }),
  fakeRaw('X002', 'beta.ma', { ns: ['a.ns.cloudflare.com', 'b.ns.cloudflare.com'], mx: 'x.mail.protection.outlook.com', spf: ['v=spf1 -all'], dmarc: ['v=DMARC1; p=reject'], sub: 20, sens: 0, redirect: true, certOk: true, tls: 'TLSv1.3', hsts: true, versions: [], privacy: true, webIp: ip('2.2.2.2', 'MA', 'valid', true, 6713), cve: 0, kev: 0, epss: 0, look: 0, lookMx: 0 }),
  fakeRaw('X003', 'gamma.gov.ma', { ns: ['ns1.ovh.net', 'ns2.ovh.net'], mx: 'mx.ovh.net', spf: [], dmarc: ['v=DMARC1; p=none'], sub: 50, sens: 2, redirect: true, certOk: true, tls: 'TLSv1.2', hsts: false, versions: [], privacy: false, webIp: ip('3.3.3.3', 'FR', 'unknown', false, 16276), cve: 1, kev: 0, epss: 0.05, look: 1, lookMx: 0 }),
  fakeRaw('T001', 'temoin.ma', { ns: ['ns1.ovh.net'], mx: 'mx.ovh.net', spf: [], dmarc: [], sub: 5, sens: 0, redirect: false, certOk: true, tls: 'TLSv1.2', hsts: false, versions: [], privacy: false, webIp: ip('4.4.4.4', 'FR', 'unknown', false, 16276), cve: 0, kev: 0, epss: 0, look: 0, lookMx: 0 })
];
const rawDir = path.join(process.env.RESULTS_DIR, 'vague-1', 'raw');
fs.mkdirSync(rawDir, { recursive: true });
for (const r of raws) fs.writeFileSync(path.join(rawDir, r.id + '.json'), JSON.stringify(r));

t('chargement du référentiel (exclusions)', () => {
  const { entities, skipped } = loadEntities(process.env.ENTITIES_FILE);
  assert.strictEqual(entities.length, 4);
  assert(skipped.some((s) => s.id === 'X004'));
});
t('indicateurs', () => {
  const { indicators, flags } = computeIndicators(raws[0], { incidents: 1, documentsIndexes: 120, metadonneesLogiciels: 1 });
  assert.strictEqual(indicators.v_tls_invalide, 1);
  assert.strictEqual(indicators.v_kev, 1);
  assert.strictEqual(indicators.v_dmarc, 1);
  assert.strictEqual(indicators.m_sosies_mx, undefined); // sosies : seulement après vérification humaine
  assert.strictEqual(indicators.d_hebergement_etranger, 1);
  assert.strictEqual(flags.dnssec_composante, 'ecosysteme');
  const good = computeIndicators(raws[1]).indicators;
  assert.strictEqual(good.v_dmarc, 0); assert.strictEqual(good.v_spf, 0); assert.strictEqual(good.d_rpki_non_valide, 0);
});

t('attribution des vulnérabilités (adresses propres seulement)', () => {
  const raw = JSON.parse(JSON.stringify(raws[1]));
  raw.dns.mxIPs = { 'mail.beta.ma': ['5.5.5.5'], 'x.mail.protection.outlook.com': ['6.6.6.6'] };
  raw.network.ips = {
    web: [{ ip: '2.2.2.2', holder: 'Maroc Telecom', country: 'MA' }, { ip: '7.7.7.7', holder: 'CLOUDFLARENET', country: 'US' }],
    mail: [{ ip: '5.5.5.5', holder: 'Maroc Telecom' }, { ip: '6.6.6.6', holder: 'MICROSOFT-CORP' }],
    dns: [{ ip: '8.8.4.4', holder: 'OVH' }]
  };
  raw.indexed = { hosts: [
    { ip: '2.2.2.2', vulns: ['CVE-A'], sensitive: [] },
    { ip: '5.5.5.5', vulns: [], sensitive: [{ port: 3389, category: 'accesDistant' }] },
    { ip: '7.7.7.7', vulns: ['CVE-B', 'CVE-C'], sensitive: [] },
    { ip: '6.6.6.6', vulns: ['CVE-D'], sensitive: [] },
    { ip: '8.8.4.4', vulns: ['CVE-E'], sensitive: [{ port: 22, category: 'accesDistant' }] }
  ], cveCount: 5, kevCount: 1, epssMax: 0.9 };
  const { indicators, flags } = computeIndicators(raw, {}, { 'CVE-A': { kev: true, epss: 0.4 }, 'CVE-E': { kev: true, epss: 0.99 } });
  assert.strictEqual(flags.cve_attribuees, 1); // seule CVE-A (site propre) ; CDN, messagerie Microsoft et DNS exclus
  assert.strictEqual(indicators.v_kev, 1);
  assert.strictEqual(indicators.v_epss_max, 0.4);
  assert.strictEqual(flags.adresses_mutualisees, 1);
  assert(Math.abs(indicators.e_services_sensibles - 1 / 3) < 1e-9); // RDP sur la messagerie propre ; SSH du DNS exclu
});

let scored;
t('scores et indices', () => {
  scored = runScore({ wave: 1 }).rows;
  const x1 = scored.find((r) => r.id === 'X001');
  const x2 = scored.find((r) => r.id === 'X002');
  assert(x1.IF > x2.IF, 'X001 doit être plus fragile que X002');
  assert(x1.RE > 0 && x1.nb_fragilites_critiques >= 3);
  assert.strictEqual(scored.length, 4);
});
t('dépendances (HHI, concentration)', () => {
  const s = runDependencies({ wave: 1 });
  const dnsRow = s.find((r) => r.couche === 'dns');
  assert.strictEqual(dnsRow.fournisseur_1, 'ovh.net');
  const pop = JSON.parse(fs.readFileSync(path.join(process.env.RESULTS_DIR, 'vague-1', 'indicateurs-population.json'), 'utf8'));
  assert.strictEqual(pop.X001.d_concentration, 1);
  const rescored = runScore({ wave: 1 }).rows.find((r) => r.id === 'X001');
  assert.strictEqual(rescored.d_concentration, 1);
});
t('exports agrégés (masquage des petits effectifs)', () => {
  runAggregate({ wave: 1, minCell: 3 });
  const pub = path.join(process.env.RESULTS_DIR, 'vague-1', 'publication');
  const sect = fs.readFileSync(path.join(pub, 'agregat-par-secteur.csv'), 'utf8');
  assert(sect.includes('Énergie'));
  const grp = fs.readFileSync(path.join(pub, 'agregat-par-groupe.csv'), 'utf8');
  assert(grp.includes('masqué'), 'le groupe témoin (n=1) doit être masqué');
  assert(fs.existsSync(path.join(pub, 'matrice-criticite-fragilite.csv')));
  assert(fs.existsSync(path.join(pub, 'prevalence-indicateurs.csv')));
});
t('liste de divulgation confidentielle', () => {
  runDisclosure({ wave: 1 });
  const f = fs.readFileSync(path.join(process.env.RESULTS_DIR, 'vague-1', 'confidentiel', 'divulgation-maCERT.csv'), 'utf8');
  assert(f.includes('alpha.ma'));
  assert(!f.includes('beta.ma'));
});
t('sosies vérifiés à la main', () => {
  const { runLookalikeExport } = require('../src/analysis/population');
  runLookalikeExport({ wave: 1 });
  const f = path.join(process.env.RESULTS_DIR, 'vague-1', 'confidentiel', 'sosies-a-verifier.csv');
  assert(fs.readFileSync(f, 'utf8').includes('faux-alpha.ma'));
  // Le chercheur classe le sosie de X001 en « tiers_legitime » : l'indicateur doit tomber à 0.
  fs.writeFileSync(path.join(tmp, 'sosies-verifies.csv'), 'id,sosie,recoit_emails,verdict\nX001,faux-alpha.ma,1,tiers_legitime\n');
  let x1 = runScore({ wave: 1 }).rows.find((r) => r.id === 'X001');
  assert.strictEqual(x1.m_sosies_mx, 0);
  // Classé « malveillant » : l'indicateur passe à 0,5 (1 sosie sur 2) et devient une fragilité critique.
  fs.writeFileSync(path.join(tmp, 'sosies-verifies.csv'), 'id,sosie,recoit_emails,verdict\nX001,faux-alpha.ma,1,malveillant\n');
  x1 = runScore({ wave: 1 }).rows.find((r) => r.id === 'X001');
  assert.strictEqual(x1.m_sosies_mx, 0.5);
  assert(x1.fragilites_critiques.includes('m_sosies_mx'));
  fs.unlinkSync(path.join(tmp, 'sosies-verifies.csv'));
});
t('remédiation entre deux vagues', () => {
  const dir2 = path.join(process.env.RESULTS_DIR, 'vague-2', 'raw');
  fs.mkdirSync(dir2, { recursive: true });
  const fixedX1 = JSON.parse(JSON.stringify(raws[0]));
  fixedX1.web.tls.apex.authorized = true; // certificat corrigé
  fixedX1.dns.dmarc = parseDmarc(['v=DMARC1; p=reject']); // DMARC corrigé
  for (const r of [fixedX1, ...raws.slice(1)]) fs.writeFileSync(path.join(dir2, r.id + '.json'), JSON.stringify(r));
  runScore({ wave: 2 });
  const rows = runCompare({ from: 1, to: 2 });
  const x1 = rows.find((r) => r.id === 'X001');
  assert(x1.corrigees_vague2 >= 2 && x1.taux_correction > 0);
});

console.log(`\n${n} tests réussis.`);
fs.rmSync(tmp, { recursive: true, force: true });
