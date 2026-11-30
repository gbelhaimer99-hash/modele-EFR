// Utilitaires communs : HTTP avec délai et identification, débit limité, CSV, domaines.
const fs = require('fs');
const path = require('path');
const { parse } = require('csv-parse/sync');
const { stringify } = require('csv-stringify/sync');
const config = require('../../config');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Limiteur par service : garantit un délai minimal entre deux requêtes vers un même hôte d'API.
const lastCall = new Map();
async function throttle(key, minDelay = config.delayMs) {
  const now = Date.now();
  const prev = lastCall.get(key) || 0;
  const wait = prev + minDelay - now;
  lastCall.set(key, Math.max(now, prev + minDelay));
  if (wait > 0) await sleep(wait);
}

async function httpGet(url, { headers = {}, timeoutMs = config.timeoutMs, redirect = 'follow', maxBytes = 2_000_000, throttleKey, minDelay, retries = 1 } = {}) {
  if (throttleKey) await throttle(throttleKey, minDelay);
  for (let attempt = 0; attempt <= retries; attempt++) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        headers: { 'user-agent': config.userAgent, ...headers },
        redirect,
        signal: ctrl.signal
      });
      // Lecture bornée du corps (on ne télécharge jamais de gros fichiers).
      let body = '';
      if (res.body && redirect !== 'manual') {
        const reader = res.body.getReader();
        let received = 0;
        const chunks = [];
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          received += value.length;
          chunks.push(value);
          if (received > maxBytes) { try { await reader.cancel(); } catch (_) {} break; }
        }
        body = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
      }
      clearTimeout(t);
      return { ok: res.ok, status: res.status, url: res.url, headers: Object.fromEntries(res.headers.entries()), body };
    } catch (err) {
      clearTimeout(t);
      if (attempt === retries) return { ok: false, status: 0, error: String(err && err.message || err) };
      await sleep(2000 * (attempt + 1));
    }
  }
}

async function httpJson(url, opts = {}) {
  const r = await httpGet(url, { ...opts, headers: { accept: 'application/json', ...(opts.headers || {}) } });
  if (!r.ok) return { ok: false, status: r.status, error: r.error };
  try { return { ok: true, data: JSON.parse(r.body) }; } catch (e) { return { ok: false, status: r.status, error: 'JSON invalide' }; }
}

// Exécute fn sur chaque élément avec un nombre limité de tâches en parallèle.
async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let i = 0;
  const workers = Array.from({ length: Math.max(1, limit) }, async () => {
    while (i < items.length) {
      const idx = i++;
      out[idx] = await fn(items[idx], idx);
    }
  });
  await Promise.all(workers);
  return out;
}

function readCsv(file) {
  const raw = fs.readFileSync(file, 'utf8').replace(/^﻿/, '');
  return parse(raw, { columns: true, skip_empty_lines: true, trim: true, relax_column_count: true });
}

function writeCsv(file, rows, columns) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const cols = columns || (rows.length ? Object.keys(rows[0]) : []);
  fs.writeFileSync(file, '﻿' + stringify(rows, { header: true, columns: cols }));
}

function writeJson(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

// Suffixes publics à plusieurs niveaux les plus utiles ici (liste volontairement courte).
const MULTI_SUFFIXES = [
  'gov.ma', 'co.ma', 'ac.ma', 'org.ma', 'net.ma', 'press.ma',
  'co.uk', 'org.uk', 'com.au', 'com.tn', 'com.eg', 'com.fr', 'gouv.fr'
];

// Domaine enregistrable (eTLD+1) approximatif : sert à regrouper les fournisseurs (ns1.ovh.net -> ovh.net).
function registrableDomain(host) {
  if (!host) return '';
  const h = String(host).toLowerCase().replace(/\.$/, '');
  const parts = h.split('.');
  for (const suf of MULTI_SUFFIXES) {
    if (h === suf) return h;
    if (h.endsWith('.' + suf)) {
      const n = suf.split('.').length;
      return parts.slice(-(n + 1)).join('.');
    }
  }
  return parts.slice(-2).join('.');
}

// Sépare un domaine en étiquette principale et suffixe (oncf.ma -> { label: 'oncf', suffix: 'ma' }).
function splitDomain(domain) {
  const d = String(domain).toLowerCase().replace(/\.$/, '');
  const reg = registrableDomain(d);
  const regParts = reg.split('.');
  return { label: regParts[0], suffix: regParts.slice(1).join('.'), registrable: reg };
}

function log(...args) {
  const ts = new Date().toISOString().replace('T', ' ').slice(0, 19);
  console.log(`[${ts}]`, ...args);
}

module.exports = {
  sleep, throttle, httpGet, httpJson, mapLimit, readCsv, writeCsv, writeJson, readJson,
  registrableDomain, splitDomain, log
};
