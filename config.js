// Configuration de la collecte. Les réglages et clés d'API se donnent dans « parametres.txt » (à la racine),
// dans un fichier .env, ou par variables d'environnement (prioritaires). Une valeur vide est ignorée.
const fs = require('fs');
const path = require('path');
for (const name of ['parametres.txt', '.env']) {
  const file = path.join(__dirname, name);
  if (!fs.existsSync(file)) continue;
  for (const line of fs.readFileSync(file, 'utf8').replace(/^﻿/, '').split(/\r?\n/)) {
    if (line.trim().startsWith('#')) continue;
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (!m) continue;
    const value = m[2].replace(/^["']|["']$/g, '');
    if (value !== '' && !process.env[m[1]]) process.env[m[1]] = value;
  }
}
// Les chemins relatifs partent de la racine de l'outil, quel que soit le dossier d'où on lance la commande.
const fromRoot = (p) => (path.isAbsolute(p) ? p : path.join(__dirname, p));

module.exports = {
  // Identification du chercheur dans chaque requête HTTP (exigence éthique : transparence).
  userAgent:
    'RechercheAcademique-ExpositionIIV/1.0 (Laboratoire sciences de l\'information, Universite Hassan II de Casablanca; contact: ' +
    (process.env.CONTACT_EMAIL || 'a-renseigner') + ')',

  // Débit volontairement bas : nombre d'entités traitées en parallèle et pause entre requêtes vers un même service.
  concurrency: Number(process.env.CONCURRENCY || 2),
  delayMs: Number(process.env.DELAY_MS || 1500),
  timeoutMs: Number(process.env.TIMEOUT_MS || 20000),

  // Mode DNS : « doh » (défaut) = résolveur public neutre via HTTPS, insensible au filtrage des réseaux
  // d'entreprise ; « native » = résolveurs classiques ci-dessous (« system » = celui du poste).
  dnsMode: (process.env.DNS_MODE || 'doh').toLowerCase(),
  dnsServers: (process.env.DNS_SERVERS || '1.1.1.1,8.8.8.8').split(',').map((s) => s.trim()),
  dohEndpoint: process.env.DOH_ENDPOINT || 'https://cloudflare-dns.com/dns-query',
  dohDelayMs: Number(process.env.DOH_DELAY_MS || 100),

  // Bases indexées (aucun scan propre : on consulte des données déjà collectées par ces services).
  shodanKey: process.env.SHODAN_API_KEY || '',

  // Listes de réputation DNS (DNSBL). Vide par défaut : vérifier les conditions d'utilisation de chaque liste
  // (Spamhaus, par exemple, exige une clé DQS et refuse les requêtes via résolveurs publics).
  dnsblZones: (process.env.DNSBL_ZONES || '').split(',').filter(Boolean),

  // Domaines sosies : nombre maximal de candidats testés par entité (requêtes DNS uniquement, aucune visite).
  typosquat: {
    maxCandidates: Number(process.env.TYPO_MAX || 400),
    tlds: ['ma', 'co.ma', 'com', 'net', 'org', 'info', 'online', 'site'],
    keywords: [
      'login', 'secure', 'securite', 'paiement', 'payment', 'portail', 'espace', 'client', 'clients',
      'compte', 'verification', 'support', 'mail', 'webmail', 'online', 'maroc', 'service', 'services'
    ]
  },

  // Mots qui signalent un sous-domaine sensible (repérés dans les noms seulement, jamais visités).
  sensitiveSubdomainWords: [
    'dev', 'test', 'staging', 'stage', 'preprod', 'pre-prod', 'recette', 'uat', 'demo', 'old', 'backup', 'bkp',
    'vpn', 'remote', 'rdp', 'citrix', 'admin', 'administration', 'intranet', 'extranet', 'webmail', 'owa',
    'mail', 'sso', 'gitlab', 'jenkins', 'jira', 'phpmyadmin', 'cpanel', 'portal', 'api'
  ],

  // Ports considérés comme sensibles lorsqu'ils sont visibles dans les bases indexées.
  sensitivePorts: {
    accesDistant: [22, 23, 3389, 5900, 5985, 5986],
    partageFichiers: [21, 139, 445, 2049],
    basesDeDonnees: [1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017],
    industriel: [102, 502, 1911, 2404, 20000, 44818, 47808],
    administrationWeb: [2082, 2083, 2086, 2087, 8080, 8443, 8888, 10000]
  },

  // Pondérations des dimensions dans les indices (pondération égale = référence ; modifiable pour l'analyse de sensibilité).
  weights: {
    IEG: { E: 1, V: 1, I: 1, D: 1 },
    IF: { V: 1, M: 1, D: 1, G: 1 }
  },

  // Fichiers d'entrée.
  entitiesFile: fromRoot(process.env.ENTITIES_FILE || 'data/entites.csv'),
  manualFile: fromRoot(process.env.MANUAL_FILE || 'data/releves-manuels.csv'),
  resultsDir: fromRoot(process.env.RESULTS_DIR || 'results')
};
