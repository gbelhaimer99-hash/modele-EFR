// Dimension V (messagerie, DNS) et D (fournisseurs) : requêtes DNS ordinaires uniquement.
const { Resolver } = require('dns').promises;
const config = require('../../config');
const { httpJson } = require('../util/common');

// Requête DNS-over-HTTPS avec le bit DO : renvoie le statut, le drapeau AD (réponse validée DNSSEC) et les réponses.
async function doh(name, type) {
  const url = `${config.dohEndpoint}?name=${encodeURIComponent(name)}&type=${type}&do=1`;
  const r = await httpJson(url, { headers: { accept: 'application/dns-json' }, throttleKey: 'doh', minDelay: config.dohDelayMs, retries: 2 });
  if (!r.ok) return { error: r.error || r.status };
  return { status: r.data.Status, ad: !!r.data.AD, answer: r.data.Answer || [] };
}

// Résolveur unifié. Mode « doh » (par défaut) : résolveur public neutre via HTTPS, insensible au filtrage
// ou à la réécriture DNS des réseaux d'entreprise. Mode « native » : résolveur classique (DNS_SERVERS).
const native = new Resolver({ timeout: 5000, tries: 2 });
if (config.dnsServers.length && config.dnsServers[0] !== 'system') native.setServers(config.dnsServers);

const TYPE_NUM = { A: 1, NS: 2, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };
const stripDot = (s) => String(s).replace(/\.$/, '');
function parseTxtData(data) {
  const parts = String(data).match(/"((?:[^"\\]|\\.)*)"/g);
  return parts ? parts.map((p) => p.slice(1, -1).replace(/\\"/g, '"')) : [String(data)];
}
const err = (code) => Object.assign(new Error(code), { code });

async function dohResolve(name, type) {
  const r = await doh(name, type);
  if (r.error) throw err('EDOH');
  if (r.status === 3) throw err('ENOTFOUND');
  if (r.status === 2) throw err('ESERVFAIL');
  if (r.status !== 0) throw err('EDNSSTATUS' + r.status);
  const ans = r.answer.filter((a) => a.type === TYPE_NUM[type]);
  if (!ans.length) throw err('ENODATA');
  switch (type) {
    case 'A': case 'AAAA': return ans.map((a) => a.data);
    case 'NS': return ans.map((a) => stripDot(a.data));
    case 'MX': return ans.map((a) => { const [p, ex] = String(a.data).split(/\s+/); return { priority: Number(p), exchange: stripDot(ex) }; });
    case 'TXT': return ans.map((a) => parseTxtData(a.data));
    case 'CAA': return ans.map((a) => { const m = String(a.data).match(/^(\d+)\s+(\w+)\s+"?([^"]*)"?/); return m ? { critical: Number(m[1]), [m[2]]: m[3] } : { raw: a.data }; });
    default: return ans.map((a) => a.data);
  }
}

const NATIVE = { A: 'resolve4', AAAA: 'resolve6', NS: 'resolveNs', MX: 'resolveMx', TXT: 'resolveTxt', CAA: 'resolveCaa' };
async function query(name, type) {
  if (config.dnsMode === 'doh') return dohResolve(name, type);
  try { return await native[NATIVE[type]](name); } catch (e) {
    // En mode natif, un délai dépassé bascule sur DoH plutôt que d'enregistrer une fausse absence.
    if (['ETIMEOUT', 'ECONNREFUSED', 'ECANCELLED'].includes(e.code)) return dohResolve(name, type);
    throw e;
  }
}
const resolver = {
  resolve4: (n) => query(n, 'A'), resolve6: (n) => query(n, 'AAAA'), resolveNs: (n) => query(n, 'NS'),
  resolveMx: (n) => query(n, 'MX'), resolveTxt: (n) => query(n, 'TXT'), resolveCaa: (n) => query(n, 'CAA')
};

async function safe(fn) {
  try { return await fn(); } catch (e) {
    if (['ENODATA', 'ENOTFOUND', 'NXDOMAIN', 'ENOTIMP'].includes(e.code)) return [];
    return { error: e.code || String(e.message || e) };
  }
}

function flatTxt(records) {
  return Array.isArray(records) ? records.map((r) => (Array.isArray(r) ? r.join('') : String(r))) : [];
}

function parseSpf(txts) {
  const spf = txts.filter((t) => /^v=spf1\b/i.test(t.trim()));
  if (spf.length === 0) return { present: false };
  if (spf.length > 1) return { present: true, multiple: true, record: spf.join(' | '), all: null };
  const m = spf[0].match(/([+\-~?]?)all\b/i);
  const qualifier = m ? (m[1] || '+') : null;
  return { present: true, multiple: false, record: spf[0], all: qualifier };
}

function parseDmarc(txts) {
  const rec = txts.find((t) => /^v=DMARC1\b/i.test(t.trim()));
  if (!rec) return { present: false };
  const tags = Object.fromEntries(rec.split(';').map((p) => p.trim()).filter(Boolean).map((p) => {
    const i = p.indexOf('=');
    return [p.slice(0, i).trim().toLowerCase(), p.slice(i + 1).trim()];
  }));
  return { present: true, record: rec, p: (tags.p || '').toLowerCase(), sp: (tags.sp || '').toLowerCase(), pct: tags.pct ? Number(tags.pct) : 100, rua: !!tags.rua };
}

async function collectDns(domain) {
  const out = { domain };
  out.A = await safe(() => resolver.resolve4(domain));
  out.AAAA = await safe(() => resolver.resolve6(domain));
  out.wwwA = await safe(() => resolver.resolve4('www.' + domain));
  out.wwwAAAA = await safe(() => resolver.resolve6('www.' + domain));
  out.NS = await safe(() => resolver.resolveNs(domain));
  out.MX = await safe(() => resolver.resolveMx(domain));
  out.CAA = await safe(() => resolver.resolveCaa(domain));

  // Sans serveur de noms ni adresse, on ne peut pas distinguer « absent » de « injoignable » :
  // l'entité est marquée en erreur pour ne pas compter de fausses absences (SPF, DMARC…).
  const empty = (v) => Array.isArray(v) && v.length === 0;
  if ((empty(out.NS) || out.NS.error) && (empty(out.A) || out.A.error) && (empty(out.wwwA) || out.wwwA.error)) {
    out.error = 'aucune réponse DNS (domaine inexistant, mal saisi ou réseau indisponible)';
    return out;
  }

  // Une requête en échec (délai, refus) n'est jamais lue comme une absence : on garde l'erreur.
  const txtOr = async (name, parser) => {
    const r = await safe(() => resolver.resolveTxt(name));
    return r && r.error ? { error: r.error } : parser(flatTxt(r));
  };
  out.spf = await txtOr(domain, parseSpf);
  // SPF délégué par « redirect= » : on suit la redirection (un niveau) pour lire la politique finale.
  if (out.spf && out.spf.present && !out.spf.all && /redirect=([^\s]+)/i.test(out.spf.record || '')) {
    const target = out.spf.record.match(/redirect=([^\s]+)/i)[1];
    const sub = await txtOr(target, parseSpf);
    if (sub && sub.present) { out.spf.all = sub.all; out.spf.redirect = target; }
  }
  out.dmarc = await txtOr('_dmarc.' + domain, parseDmarc);
  out.mtaSts = await txtOr('_mta-sts.' + domain, (t) => ({ present: t.some((x) => /^v=STSv1/i.test(x)) }));
  out.tlsRpt = await txtOr('_smtp._tls.' + domain, (t) => ({ present: t.some((x) => /^v=TLSRPTv1/i.test(x)) }));

  // Adresses des serveurs de messagerie (pour la dimension D : hébergement de la messagerie).
  out.mxIPs = {};
  if (Array.isArray(out.MX)) {
    for (const mx of out.MX.slice(0, 5)) out.mxIPs[mx.exchange] = await safe(() => resolver.resolve4(mx.exchange));
  }
  // Adresses des serveurs de noms.
  out.nsIPs = {};
  if (Array.isArray(out.NS)) {
    for (const ns of out.NS.slice(0, 6)) out.nsIPs[ns] = await safe(() => resolver.resolve4(ns));
  }

  // DNSSEC : DS publié chez le parent + validation de la réponse (drapeau AD).
  const ds = await doh(domain, 'DS');
  const a = await doh(domain, 'A');
  out.dnssec = {
    dsPresent: Array.isArray(ds.answer) && ds.answer.some((r) => r.type === 43),
    validated: !!a.ad,
    error: ds.error || a.error || null
  };
  return out;
}

// Vérifie si une zone parente (ex. « ma. », « gov.ma. ») est elle-même signée : sert à distinguer
// l'absence de DNSSEC due à l'entité de celle due à l'écosystème (registre).
const parentCache = new Map();
async function parentSigned(zone) {
  if (parentCache.has(zone)) return parentCache.get(zone);
  const ds = await doh(zone, 'DS');
  const key = await doh(zone, 'DNSKEY');
  const res = {
    zone,
    dsInParent: Array.isArray(ds.answer) && ds.answer.some((r) => r.type === 43),
    dnskeyPresent: Array.isArray(key.answer) && key.answer.some((r) => r.type === 48),
    validated: !!key.ad
  };
  parentCache.set(zone, res);
  return res;
}

module.exports = { collectDns, parentSigned, parseSpf, parseDmarc, resolver };
