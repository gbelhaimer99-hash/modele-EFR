// Dimensions V (chiffrement, en-têtes, divulgation de versions) et G (security.txt, protection des données).
// Équivalent d'une visite ordinaire : page d'accueil et fichier security.txt seulement.
const tls = require('tls');
const config = require('../../config');
const { httpGet } = require('../util/common');

function tlsInfo(host) {
  return new Promise((resolve) => {
    const socket = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false, timeout: 15000 }, () => {
      const cert = socket.getPeerCertificate(false) || {};
      const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
      resolve({
        host,
        reachable: true,
        protocol: socket.getProtocol(),
        authorized: socket.authorized,
        authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
        issuer: cert.issuer ? (cert.issuer.O || cert.issuer.CN || '') : '',
        validTo: validTo ? validTo.toISOString() : null,
        daysLeft: validTo ? Math.round((validTo - Date.now()) / 86400000) : null,
        keyBits: cert.bits || null
      });
      socket.end();
    });
    socket.on('error', (e) => resolve({ host, reachable: false, error: e.code || e.message }));
    socket.on('timeout', () => { socket.destroy(); resolve({ host, reachable: false, error: 'timeout' }); });
  });
}

const SECURITY_HEADERS = ['strict-transport-security', 'content-security-policy', 'x-frame-options', 'x-content-type-options', 'referrer-policy', 'permissions-policy'];
const PRIVACY_RE = /09[-.\s]?08|\bCNDP\b|donn[ée]es? [àa] caract[èe]re personnel|protection des donn[ée]es|politique de confidentialit[ée]|privacy policy|حماية المعطيات/i;

function versionDisclosure(headers, html) {
  const found = [];
  for (const h of ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator']) {
    if (headers[h] && /\d/.test(headers[h])) found.push(`${h}: ${headers[h]}`);
  }
  const gen = (html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i) || [])[1];
  if (gen && /\d/.test(gen)) found.push(`generator: ${gen}`);
  return found;
}

async function collectWeb(domain) {
  const out = { domain, tls: {}, http: null, httpRedirectsToHttps: null, securityTxt: null };

  // Hôte principal : www si l'apex ne répond pas.
  out.tls.apex = await tlsInfo(domain);
  out.tls.www = await tlsInfo('www.' + domain);
  const host = out.tls.apex.reachable ? domain : (out.tls.www.reachable ? 'www.' + domain : domain);
  out.mainHost = host;
  if (!out.tls.apex.reachable && !out.tls.www.reachable) {
    out.error = 'site injoignable en HTTPS (apex et www)';
  }

  // Redirection HTTP -> HTTPS.
  const plain = await httpGet(`http://${host}/`, { redirect: 'manual', throttleKey: host });
  if (plain.status) {
    const loc = plain.headers && plain.headers.location || '';
    out.httpRedirectsToHttps = plain.status >= 300 && plain.status < 400 && /^https:\/\//i.test(loc);
  }

  // Page d'accueil en HTTPS.
  const page = await httpGet(`https://${host}/`, { throttleKey: host, maxBytes: 2_000_000 });
  if (page.status) {
    const h = page.headers || {};
    // Page de contrôle anti-robots (pare-feu applicatif) : ses en-têtes ne sont pas ceux du site réel.
    const challenge = (/^(403|429|503|405)$/.test(String(page.status)) || page.status === 200) &&
      /Just a moment|Attention Required|cf-chl|Request Rejected|Bot Verification|V(é|&eacute;)rification de s(é|&eacute;)curit(é|&eacute;)|captcha/i.test((page.body || '').slice(0, 20000)) &&
      (page.body || '').length < 60000;
    out.http = {
      status: page.status,
      challenge,
      finalUrl: page.url,
      headersPresent: Object.fromEntries(SECURITY_HEADERS.map((k) => [k, !!h[k]])),
      hstsValue: h['strict-transport-security'] || null,
      versionDisclosure: versionDisclosure(h, page.body || ''),
      privacyMention: PRIVACY_RE.test(page.body || ''),
      cookies: (h['set-cookie'] || '').length > 0
    };
  } else {
    out.http = { error: page.error };
  }

  // security.txt (RFC 9116) : emplacement standard, prévu pour être lu.
  const st = await httpGet(`https://${host}/.well-known/security.txt`, { throttleKey: host, maxBytes: 50_000 });
  out.securityTxt = { present: st.ok && /^\s*Contact\s*:/im.test(st.body || ''), status: st.status };
  return out;
}

module.exports = { collectWeb, tlsInfo, versionDisclosure, PRIVACY_RE };
