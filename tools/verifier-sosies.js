// Pré-vérification passive des sosies de priorité haute (aucune visite des sites suspects) :
// DNS (DoH), propriétaire du réseau (RIPEstat), comparaison avec l'infrastructure de l'entité légitime.
const fs = require('fs');
const path = require('path');
const { readCsv, writeCsv, httpJson, readJson } = require('../src/util/common');
const config = require('../config');

const dir = path.join(config.resultsDir, 'vague-1');
const rows = readCsv(path.join(dir, 'confidentiel', 'sosies-a-verifier.csv'));
const PARKING = /sedo|bodis|parkingcrew|above\.com|afternic|dan\.com|uniregistry|namebright|parking|domaincontrol\.com|hugedomains|undeveloped|dsredirection|voodoo/i;
const GENERIC_MAIL = /outlook\.com|google\.com|googlemail|protection\.outlook|zoho|ovh\.net|yahoodns|mailgun/i;
const arr = (v) => (Array.isArray(v) ? v : []);
const reg = (h) => String(h || '').toLowerCase().replace(/\.$/, '').split('.').slice(-2).join('.');

async function doh(name, type) {
  const r = await httpJson(`https://cloudflare-dns.com/dns-query?name=${name}&type=${type}`, { headers: { accept: 'application/dns-json' }, throttleKey: 'doh', minDelay: 100 });
  if (!r.ok) return [];
  const t = { A: 1, NS: 2, MX: 15 }[type];
  return (r.data.Answer || []).filter((a) => a.type === t).map((a) => String(a.data).replace(/\.$/, ''));
}
const holderCache = {};
async function holder(ip) {
  if (holderCache[ip]) return holderCache[ip];
  const ni = await httpJson(`https://stat.ripe.net/data/network-info/data.json?resource=${ip}&sourceapp=recherche-exposition-iiv`, { throttleKey: 'ripestat', minDelay: 400 });
  const asn = ni.ok ? (ni.data.data.asns || [])[0] : null;
  let h = '';
  if (asn) { const ov = await httpJson(`https://stat.ripe.net/data/as-overview/data.json?resource=AS${asn}&sourceapp=recherche-exposition-iiv`, { throttleKey: 'ripestat', minDelay: 400 }); h = ov.ok ? ov.data.data.holder : ''; }
  return (holderCache[ip] = { asn, holder: h });
}

(async () => {
  const out = [];
  for (const r of rows) {
    if (r.priorite !== 'haute' || r.verdict) { out.push({ ...r, justification: r.verdict ? 'pré-rempli (défensif présumé ou domaine d\'une autre entité de l\'échantillon)' : '' }); continue; }
    const legit = readJson(path.join(dir, 'raw', `${r.id}.json`));
    const legitWeb = arr(((legit.network || {}).ips || {}).web);
    const legitIps = new Set(legitWeb.map((x) => x.ip));
    const legitHolders = new Set(legitWeb.map((x) => x.holder).filter((h) => h && !/cloudflare|akamai|amazon|microsoft|google|fastly/i.test(h)));
    const legitMx = new Set(arr((legit.dns || {}).MX).map((m) => reg(m.exchange)).filter((d) => !GENERIC_MAIL.test(d)));
    const legitNs = new Set(arr((legit.dns || {}).NS).map(reg));

    const [a, ns, mx] = [await doh(r.sosie, 'A'), await doh(r.sosie, 'NS'), await doh(r.sosie, 'MX')];
    const holders = [];
    for (const ip of a.slice(0, 2)) holders.push(await holder(ip));
    const nsReg = ns.map(reg); const mxReg = mx.map((m) => reg(m.split(/\s+/).pop()));
    let verdict = 'suspect'; let why = '';
    if (a.some((ip) => legitIps.has(ip))) { verdict = 'defensif'; why = 'même adresse IP que le site de l\'entité'; }
    else if (mxReg.some((d) => legitMx.has(d) || d === legit.domaine)) { verdict = 'defensif'; why = 'même messagerie que l\'entité (' + mxReg.join(', ') + ')'; }
    else if (holders.some((h) => legitHolders.has(h.holder))) { verdict = 'defensif'; why = 'même hébergeur que le site de l\'entité (' + holders.map((h) => h.holder).join(', ') + ')'; }
    else if (nsReg.some((d) => legitNs.has(d)) && !/cloudflare|ovh|amazon|google|azure/i.test(nsReg.join(','))) { verdict = 'defensif'; why = 'mêmes serveurs de noms que l\'entité (' + nsReg.join(', ') + ')'; }
    else if (PARKING.test(nsReg.join(' ') + ' ' + holders.map((h) => h.holder).join(' '))) { verdict = 'parking'; why = 'serveurs de noms ou hébergeur de stationnement de domaines (' + [...new Set(nsReg)].join(', ') + ')'; }
    else if (!a.length && !mx.length) { verdict = 'parking'; why = 'enregistré mais inactif (ni adresse ni messagerie)'; }
    else { why = 'infrastructure distincte de l\'entité' + (mx.length ? ', capable de recevoir des e-mails' : '') + ' — hébergeur : ' + (holders.map((h) => h.holder).join(', ') || 'aucune adresse') + ' ; NS : ' + ([...new Set(nsReg)].join(', ') || '—'); }
    out.push({ ...r, recoit_emails: mx.length ? 1 : 0, verdict, justification: why });
  }
  writeCsv(path.join(dir, 'confidentiel', 'sosies-preverifies.csv'), out, ['priorite', 'id', 'domaine_legitime', 'sosie', 'technique', 'resout_adresse', 'recoit_emails', 'defensif_presume', 'verdict', 'justification']);
  const c = {}; for (const o of out.filter((x) => x.priorite === 'haute')) c[o.verdict] = (c[o.verdict] || 0) + 1;
  console.log('termine', JSON.stringify(c));
})();
