// Transformation des données brutes en indicateurs de risque normalisés entre 0 (bon) et 1 (mauvais).
// Chaque indicateur est rattaché à une dimension (E, V, M, I, D, G) et à une composante de responsabilité :
// « entite » (ce que l'entité contrôle), « fournisseur » (hébergeur, prestataire), « ecosysteme » (registre, routage national).

const clamp = (x) => (x == null || Number.isNaN(x) ? null : Math.max(0, Math.min(1, x)));
const logScale = (n, decades) => (n == null ? null : clamp(Math.log10(n + 1) / decades));
const arr = (v) => (Array.isArray(v) ? v : []);

const META = {
  // E — Exposition
  e_sous_domaines: { dim: 'E', comp: 'entite', label: 'Étendue de la surface (sous-domaines publiés)' },
  e_noms_sensibles: { dim: 'E', comp: 'entite', label: 'Sous-domaines sensibles visibles (test, admin, VPN…)' },
  e_services_sensibles: { dim: 'E', comp: 'entite', label: 'Services sensibles exposés (bases indexées)' },
  e_adresses_ip: { dim: 'E', comp: 'entite', label: "Nombre d'adresses IP exposées" },
  // V — Vulnérabilité
  v_tls_invalide: { dim: 'V', comp: 'entite', label: 'Certificat invalide ou expiré', critique: true },
  v_tls_ancien: { dim: 'V', comp: 'entite', label: 'Protocole TLS négocié antérieur à 1.2', critique: true },
  v_cert_expiration: { dim: 'V', comp: 'entite', label: 'Certificat expirant sous 15 jours' },
  v_pas_redirection_https: { dim: 'V', comp: 'entite', label: 'Pas de redirection HTTP vers HTTPS' },
  v_hsts_absent: { dim: 'V', comp: 'entite', label: 'HSTS absent' },
  v_entetes_absents: { dim: 'V', comp: 'entite', label: 'En-têtes de sécurité absents (part)' },
  v_versions_divulguees: { dim: 'V', comp: 'entite', label: 'Versions logicielles divulguées' },
  v_cve: { dim: 'V', comp: 'entite', label: 'Vulnérabilités connues (CVE) indexées' },
  v_kev: { dim: 'V', comp: 'entite', label: 'Vulnérabilité activement exploitée (catalogue KEV)', critique: true },
  v_epss_max: { dim: 'V', comp: 'entite', label: "Probabilité d'exploitation maximale (EPSS)" },
  v_spf: { dim: 'V', comp: 'entite', label: 'Politique SPF absente ou permissive' },
  v_dmarc: { dim: 'V', comp: 'entite', label: 'Politique DMARC absente ou non contraignante', critique: true },
  v_mta_sts: { dim: 'V', comp: 'entite', label: 'MTA-STS absent' },
  v_dnssec: { dim: 'V', comp: 'variable', label: 'DNSSEC absent (entité ou écosystème selon la zone parente)' },
  v_redondance_ns: { dim: 'V', comp: 'entite', label: 'Serveurs de noms peu redondants' },
  // M — Menace observée
  // Sosies : renseignés uniquement après vérification humaine (data/sosies-verifies.csv), sinon trop de faux positifs.
  m_sosies: { dim: 'M', comp: 'entite', label: 'Domaines sosies malveillants ou suspects (vérifiés à la main)' },
  m_sosies_mx: { dim: 'M', comp: 'entite', label: 'Domaines sosies vérifiés capables de recevoir des e-mails', critique: true },
  m_reputation: { dim: 'M', comp: 'fournisseur', label: 'Adresse présente sur une liste de réputation' },
  m_incidents: { dim: 'M', comp: 'entite', label: 'Incident public 2023-2026 (relevé manuel)' },
  m_defacements: { dim: 'M', comp: 'entite', label: 'Défacement archivé (relevé manuel)' },
  // I — Fuite informationnelle (relevés manuels, comptages)
  i_documents: { dim: 'I', comp: 'entite', label: 'Documents publics indexés' },
  i_metadonnees: { dim: 'I', comp: 'entite', label: 'Métadonnées révélant des logiciels internes' },
  i_repertoires: { dim: 'I', comp: 'entite', label: 'Répertoires ouverts indexés' },
  i_pages_erreur: { dim: 'I', comp: 'entite', label: "Pages d'erreur détaillées indexées" },
  // D — Dépendance
  d_hebergement_etranger: { dim: 'D', comp: 'fournisseur', label: 'Part des services hébergés hors du Maroc' },
  d_rpki_non_valide: { dim: 'D', comp: 'ecosysteme', label: 'Part des préfixes non protégés par RPKI' },
  // Exclu des indices : PeeringDB ne documente pas les membres des IXP marocains (donnée non fiable). Conservé à titre descriptif.
  d_hors_ixp: { dim: 'D', comp: 'ecosysteme', label: "Réseau d'hébergement absent des IXP marocains (PeeringDB, descriptif)", exclu: true },
  d_concentration: { dim: 'D', comp: 'fournisseur', label: 'Dépendance à un fournisseur partagé (calculée au niveau de la population)' },
  // G — Gouvernance observable (risque = absence de bonne pratique)
  g_security_txt: { dim: 'G', comp: 'entite', label: 'Pas de security.txt' },
  g_protection_donnees: { dim: 'G', comp: 'entite', label: 'Aucune mention de protection des données' },
  g_remediation: { dim: 'G', comp: 'entite', label: 'Faiblesses non corrigées entre deux vagues (calculé par la comparaison)' }
};

function spfRisk(spf) {
  if (!spf || spf.error) return null;
  if (!spf.present) return 1;
  if (spf.multiple) return 1;
  return { '+': 1, '?': 0.5, '~': 0.25, '-': 0 }[spf.all] ?? 0.75;
}
function dmarcRisk(d) {
  if (!d || d.error) return null;
  if (!d.present) return 1;
  if (d.p === 'reject') return d.pct < 100 ? 0.25 : 0;
  if (d.p === 'quarantine') return 0.25;
  return 0.75; // p=none ou valeur invalide
}

// Plateformes mutualisées (CDN, grands clouds) : une adresse y sert de nombreux clients, donc les
// vulnérabilités que Shodan y voit ne peuvent pas être attribuées à l'entité.
const ANYCAST_DNS = /cloudflare|amazon|aws|microsoft|azure|google|ns1|ultradns|neustar|akamai|dyn|oracle|gandi|godaddy/i;
const SHARED_PLATFORM = /cloudflare|akamai|amazon|aws|microsoft|azure|google|fastly|incapsula|imperva|sucuri|edgecast|limelight|stackpath|cdn77|bunny|vercel|netlify|github|wix|squarespace|shopify/i;

// Adresses attribuables à l'entité : celles de son site web, et celles de sa messagerie lorsqu'elle
// est hébergée sous son propre domaine. Les serveurs DNS et la messagerie des prestataires sont exclus.
function ownAddresses(raw) {
  const net = raw.network && !raw.network.error ? raw.network : null;
  const dns = raw.dns && !raw.dns.error ? raw.dns : {};
  if (!net) return { own: [], shared: [] };
  const reg = String(raw.domaine || '').toLowerCase();
  const ownMailIps = new Set();
  for (const [ex, ips] of Object.entries(dns.mxIPs || {})) {
    if (ex.toLowerCase() === reg || ex.toLowerCase().endsWith('.' + reg)) for (const ip of arr(ips)) ownMailIps.add(ip);
  }
  const candidates = [...arr(net.ips.web), ...arr(net.ips.mail).filter((x) => ownMailIps.has(x.ip))];
  const own = []; const shared = [];
  for (const x of candidates) (SHARED_PLATFORM.test(x.holder || '') ? shared : own).push(x.ip);
  return { own: [...new Set(own)], shared: [...new Set(shared)] };
}

function computeIndicators(raw, manual = {}, vulnInfo = null) {
  const ind = {};
  const flags = {};
  const ct = raw.ct && !raw.ct.error ? raw.ct : null;
  const dns = raw.dns && !raw.dns.error ? raw.dns : null;
  const web = raw.web && !raw.web.error ? raw.web : null;
  const net = raw.network && !raw.network.error ? raw.network : null;
  const idx = raw.indexed && !raw.indexed.error ? raw.indexed : null;
  const th = raw.threat && !raw.threat.error ? raw.threat : null;

  // E
  ind.e_sous_domaines = ct ? logScale(ct.subdomainCount, 3) : null; // 1 000 sous-domaines -> 1
  ind.e_noms_sensibles = ct ? clamp(ct.sensitiveCount / 10) : null;
  const { own, shared } = ownAddresses(raw);
  flags.adresses_mutualisees = shared.length;
  const hasPerHost = idx && Array.isArray(idx.hosts) && idx.hosts.some((h) => Array.isArray(h.vulns) || Array.isArray(h.sensitive));
  const idxHosts = idx ? idx.hosts.filter((h) => !h.skipped && (!hasPerHost || own.includes(h.ip))) : [];
  const shodanActive = idx && idx.hosts.some((h) => !h.skipped);
  if (shodanActive) {
    const sens = hasPerHost ? idxHosts.flatMap((h) => arr(h.sensitive)) : arr(idx.sensitiveServices);
    ind.e_services_sensibles = own.length || !hasPerHost ? clamp(sens.length / 3) : null;
  }
  ind.e_adresses_ip = net ? logScale(own.length + shared.length, 2) : null;

  // V
  if (web) {
    const main = web.mainHost === web.domain ? web.tls.apex : web.tls.www;
    if (main && main.reachable) {
      ind.v_tls_invalide = main.authorized ? 0 : 1;
      ind.v_tls_ancien = ['TLSv1', 'TLSv1.1', 'SSLv3'].includes(main.protocol) ? 1 : 0;
      ind.v_cert_expiration = main.daysLeft != null && main.daysLeft < 15 ? 1 : 0;
    }
    ind.v_pas_redirection_https = web.httpRedirectsToHttps == null ? null : (web.httpRedirectsToHttps ? 0 : 1);
    if (web.http && web.http.challenge) flags.page_controle_antirobots = true;
    if (web.http && web.http.headersPresent && !web.http.challenge) {
      const hp = web.http.headersPresent;
      ind.v_hsts_absent = hp['strict-transport-security'] ? 0 : 1;
      const others = ['content-security-policy', 'x-frame-options', 'x-content-type-options', 'referrer-policy'];
      ind.v_entetes_absents = others.filter((k) => !hp[k]).length / others.length;
      ind.v_versions_divulguees = web.http.versionDisclosure.length ? 1 : 0;
      ind.g_protection_donnees = web.http.privacyMention ? 0 : 1;
    }
    ind.g_security_txt = web.securityTxt ? (web.securityTxt.present ? 0 : 1) : null;
  }
  if (shodanActive) {
    if (hasPerHost) {
      // CVE des seules adresses propres à l'entité ; KEV et EPSS lus dans l'enrichissement (commande « enrich »).
      const cves = [...new Set(idxHosts.flatMap((h) => arr(h.vulns)))];
      flags.cve_attribuees = cves.length;
      if (own.length) {
        ind.v_cve = clamp(cves.length / 5);
        if (vulnInfo) {
          ind.v_kev = cves.some((c) => vulnInfo[c] && vulnInfo[c].kev) ? 1 : 0;
          ind.v_epss_max = cves.length ? clamp(Math.max(0, ...cves.map((c) => (vulnInfo[c] && vulnInfo[c].epss) || 0))) : 0;
        } else if (!cves.length) { ind.v_kev = 0; ind.v_epss_max = 0; }
      }
    } else {
      ind.v_cve = clamp(idx.cveCount / 5);
      ind.v_kev = idx.kevCount > 0 ? 1 : 0;
      ind.v_epss_max = clamp(idx.epssMax);
    }
  }
  if (dns) {
    ind.v_spf = spfRisk(dns.spf);
    ind.v_dmarc = dmarcRisk(dns.dmarc);
    ind.v_mta_sts = dns.mtaSts && !dns.mtaSts.error ? (dns.mtaSts.present ? 0 : 0.5) : null;
    const nsCount = arr(dns.NS).length;
    const nsProviders = new Set(arr(dns.NS).map((n) => n.toLowerCase().split('.').slice(-2).join('.')));
    // RFC 2182 : diversité topologique. Moins de 2 serveurs -> 1 ; tous dans un même AS -> 0,5, sauf grands DNS
    // distribués en anycast (Cloudflare, AWS, Azure, Google, NS1…), considérés comme redondants.
    const nsInfos = net ? arr(net.ips.dns) : [];
    const nsAsns = new Set(nsInfos.map((x) => x.asn).filter(Boolean));
    const anycast = nsInfos.length > 0 && nsInfos.every((x) => ANYCAST_DNS.test(x.holder || ''));
    ind.v_redondance_ns = !Array.isArray(dns.NS) ? null : (nsCount < 2 ? 1 : (nsAsns.size >= 2 || anycast ? 0 : (nsAsns.size === 1 ? 0.5 : (nsProviders.size < 2 ? 0.5 : 0))));
    if (dns.dnssec && !dns.dnssec.error) {
      ind.v_dnssec = dns.dnssec.dsPresent && dns.dnssec.validated ? 0 : 1;
      // Si la zone parente n'est pas signée, l'absence de DNSSEC relève de l'écosystème, pas de l'entité.
      const parents = Object.values(raw.parentZones || {});
      const parentUnsigned = parents.length > 0 && parents.some((p) => !p.dsInParent || !p.dnskeyPresent);
      flags.dnssec_composante = parentUnsigned ? 'ecosysteme' : 'entite';
    }
  }

  // M
  if (th) {
    // Valeurs brutes non vérifiées gardées à titre indicatif ; les indicateurs m_sosies* sont remplis par « score »
    // à partir des verdicts humains (data/sosies-verifies.csv). Sans verdicts, ils restent vides.
    flags.sosies_bruts = th.nonDefensive;
  }
  if (Array.isArray(raw.reputation)) ind.m_reputation = raw.reputation.some((r) => arr(r.listed).length) ? 1 : 0;
  if (manual.incidents != null) ind.m_incidents = manual.incidents > 0 ? 1 : 0;
  if (manual.defacements != null) ind.m_defacements = manual.defacements > 0 ? 1 : 0;

  // I
  if (manual.documentsIndexes != null) ind.i_documents = logScale(manual.documentsIndexes, 3);
  if (manual.metadonneesLogiciels != null) ind.i_metadonnees = manual.metadonneesLogiciels > 0 ? 1 : 0;
  if (manual.repertoiresOuverts != null) ind.i_repertoires = manual.repertoiresOuverts > 0 ? 1 : 0;
  if (manual.pagesErreur != null) ind.i_pages_erreur = manual.pagesErreur > 0 ? 1 : 0;

  // D
  if (net) {
    const infos = Object.values(net.ips).flat();
    if (infos.length) {
      const withCountry = infos.filter((x) => x.country);
      ind.d_hebergement_etranger = withCountry.length ? withCountry.filter((x) => x.country !== 'MA').length / withCountry.length : null;
      const withRpki = infos.filter((x) => x.rpki);
      ind.d_rpki_non_valide = withRpki.length ? withRpki.filter((x) => x.rpki !== 'valid').length / withRpki.length : null;
      const webInfos = arr(net.ips.web).filter((x) => x.presentAtMoroccanIxp != null);
      ind.d_hors_ixp = webInfos.length ? (webInfos.some((x) => x.presentAtMoroccanIxp) ? 0 : 1) : null;
    }
  }
  return { indicators: ind, flags };
}

// Fournisseurs de l'entité par couche : sert à l'analyse de dépendance (HHI, points uniques de défaillance).
function providersOf(raw) {
  const reg = (h) => String(h || '').toLowerCase().replace(/\.$/, '').split('.').slice(-2).join('.');
  const dns = raw.dns && !raw.dns.error ? raw.dns : {};
  const net = raw.network && !raw.network.error ? raw.network : { ips: {} };
  const asLabel = (x) => (x.asn ? `AS${x.asn}${x.holder ? ' ' + x.holder : ''}` : null);
  const first = (list) => (list.length ? list[0] : null);
  return {
    dns: first([...new Set(arr(dns.NS).map(reg))].sort()),
    messagerie: first([...new Set(arr(dns.MX).map((m) => reg(m.exchange)))].sort()),
    hebergement_web: first(arr(net.ips.web).map(asLabel).filter(Boolean)),
    hebergement_messagerie: first(arr(net.ips.mail).map(asLabel).filter(Boolean)),
    pays_web: first(arr(net.ips.web).map((x) => x.country).filter(Boolean))
  };
}

module.exports = { META, computeIndicators, providersOf, spfRisk, dmarcRisk };
