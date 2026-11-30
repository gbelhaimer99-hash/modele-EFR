# Modèle EFR — radiographie passive des cyberrisques des organisations d'importance vitale

Code source de l'article :

> Belhaimer, G., Yalid, A., & Ibn Batouta, Z. (2026). *Radiographie passive des cyberrisques dans les secteurs d'importance vitale au Maroc : le modèle EFR à trois indices*. Soumis à la Revue Méditerranéenne des Télécommunications (RMT), numéro spécial « Transition numérique ».

L'outil mesure, **de l'extérieur et sans intrusion**, ce qu'une organisation expose publiquement sur Internet. Il note six dimensions observables :

| Dimension | Ce qui est observé |
|---|---|
| **E** Exposition | Sous-domaines (transparence des certificats), services exposés déjà indexés |
| **V** Vulnérabilité | TLS, en-têtes de sécurité, SPF / DKIM / DMARC / MTA-STS, DNSSEC, vulnérabilités connues (KEV, EPSS) |
| **M** Menace | Domaines sosies vérifiés, listes de réputation, incidents publics |
| **I** Fuite informationnelle | Documents indexés, métadonnées, répertoires ouverts, pages d'erreur |
| **D** Dépendance | Fournisseurs DNS, messagerie et hébergement, pays d'hébergement, RPKI |
| **G** Gouvernance observable | `security.txt`, politique de divulgation, mentions de protection des données |

Il en tire trois indices par organisation :

- **IEG** (exposition globale) = moyenne(E, V, I, D) ;
- **IF** (fragilité) = moyenne(V, M, D, G) ;
- **RE** (risque) = IF × criticité / 18, la criticité étant notée de 0 à 18 par un panel de juges (six critères C1 à C6).

## Garde-fous éthiques intégrés au code

- **Aucun scan** : pas de balayage de ports, pas de test de vulnérabilité, pas d'authentification. Les services exposés et les CVE viennent de **bases déjà indexées** (Shodan, consultation d'hôte).
- Requêtes équivalentes à celles d'un visiteur ordinaire : DNS (via DoH), page d'accueil, `/.well-known/security.txt`, poignée de main TLS.
- **Domaines sosies** : uniquement des requêtes DNS et des données de réseau publiques. Aucun site suspect n'est visité.
- **Débit bas** (2 organisations en parallèle, 1,5 s entre deux requêtes vers un même service) et **User-Agent identifiant le chercheur** avec une adresse de contact.
- **Contrôle de connectivité** au démarrage : sans DNS ni HTTPS fonctionnels, la collecte s'arrête, pour ne pas enregistrer de fausses absences.
- **Séparation des sorties** : `publication/` (agrégats, cellules de moins de 3 organisations masquées) et `confidentiel/` (détails par organisation, réservés à une divulgation coordonnée auprès de l'autorité nationale, jamais publiés).
- Exclus : bases de fuites, identifiants, données personnelles.

**Ce dépôt ne contient aucune donnée de l'étude** : ni la liste des organisations, ni les notes des juges, ni les résultats par organisation. Le fichier `exemple/entites-exemple.csv` ne contient que des organisations fictives et des domaines réservés (`example.com`, `example.org`, `example.net`).

## Architecture

```
src/
├── index.js            ligne de commande (collect, sosies, score, deps, aggregate, disclosure)
├── entities.js         lecture du référentiel (CSV) et des relevés manuels
├── collect.js          orchestration : contrôle de connectivité, file d'attente, reprise
├── collectors/         un module par source, données brutes en JSON par organisation
│   ├── dns.js          NS, MX, SPF, DMARC, MTA-STS, DNSSEC (DoH Cloudflare)
│   ├── ct.js           sous-domaines par la transparence des certificats (crt.sh, Cert Spotter)
│   ├── web.js          TLS, en-têtes HTTP, security.txt
│   ├── network.js      ASN, pays, RPKI (RIPEstat)
│   ├── indexed.js      services et CVE déjà indexés (Shodan), scores EPSS
│   └── threat.js       génération et résolution des domaines sosies, listes de réputation
├── analysis/
│   ├── enrich.js       catalogue KEV et scores EPSS
│   ├── indicators.js   35 indicateurs binaires ou continus (0 = bon, 1 = mauvais)
│   ├── scores.js       scores par dimension, IEG, IF, RE
│   └── population.js   concentration des fournisseurs (HHI), agrégats publiables, liste de divulgation
└── util/common.js      HTTP avec limitation de débit, CSV, journal
tools/verifier-sosies.js  pré-vérification passive des sosies (DNS, réseau, comparaison à l'infrastructure légitime)
stats/                    tests d'hypothèses et analyses de sensibilité (Python)
test/run-tests.js         tests hors ligne sur des données fictives
```

## Installation

```bash
# Node.js 18 ou plus récent
npm install
npm test        # 15 tests hors ligne
```

Réglages : créer un fichier `parametres.txt` à la racine (modèle : `.env.exemple`). Les variables d'environnement, si elles existent, sont prioritaires. Ce fichier n'est jamais versionné.

| Réglage | Rôle | Obligatoire |
|---|---|---|
| `CONTACT_EMAIL` | Adresse affichée dans le User-Agent | Oui (éthique) |
| `DNS_MODE` | `doh` (par défaut) ou `native` | Non |
| `SHODAN_API_KEY` | Consultation des bases indexées (dimensions E et V) | Recommandé |
| `CERTSPOTTER_KEY` | Évite les limites horaires de Cert Spotter | Non |
| `DNSBL_ZONES` | Listes de réputation DNS, séparées par des virgules (vérifier leurs conditions d'utilisation) | Non |
| `CONCURRENCY`, `DELAY_MS` | Débit (par défaut 2 et 1500) | Non |

## Données d'entrée

1. **`data/entites.csv`** : une ligne par organisation, avec les colonnes de `exemple/entites-exemple.csv` (identifiant, groupe A / B / C, secteur, statut, régulateur, notes C1 à C6, score total, décision, domaine principal). Plusieurs domaines possibles, séparés par `;`.
   - Les lignes avec un motif d'exclusion ou la décision « Non retenu » sont ignorées.
   - Option `--strict` : ne garder que « Inclus » et « Témoin ».
2. **`data/releves-manuels.csv`** (dimensions M et I, relevés à la main) : incidents publics, défacements, documents indexés, métadonnées, répertoires ouverts, pages d'erreur. Sur les sites de revendication, **nom et date seulement**, jamais les données.
3. **`data/sosies-verifies.csv`** : verdicts humains sur les domaines sosies (`malveillant`, `suspect`, `parking`, `tiers_legitime`, `defensif`).

## Déroulement (une vague de mesure, comme dans l'article)

```bash
node src/index.js collect   --wave 1 --strict   # données brutes : results/vague-1/raw/*.json
node src/index.js enrich    --wave 1            # catalogue KEV et scores EPSS
node src/index.js sosies    --wave 1            # sosies à vérifier : confidentiel/sosies-a-verifier.csv
node tools/verifier-sosies.js                   # pré-vérification passive, puis verdicts à la main
node src/index.js score     --wave 1            # indicateurs et indices
node src/index.js deps      --wave 1            # concentration des fournisseurs (HHI)
node src/index.js score     --wave 1            # relancer pour intégrer la concentration
node src/index.js aggregate --wave 1            # exports agrégés publiables
node src/index.js disclosure --wave 1           # liste confidentielle pour la divulgation coordonnée

pip install -r stats/requirements.txt
python stats/tests.py .                         # H1 à H7 : Mann-Whitney, Kruskal-Wallis, Fisher + Holm, régression bêta
python stats/sensibilite.py .                   # Monte-Carlo de Dirichlet sur les pondérations, seuils de la matrice
```

Options de `collect` : `--only X001,X002`, `--modules dns,ct,web,network,indexed,threat`, `--force`. La collecte reprend là où elle s'est arrêtée. Vérifier `results/vague-1/erreurs-collecte.csv` avant de calculer les scores.

Le code permet aussi une seconde vague (`collect --wave 2`, puis `compare --from 1 --to 2`) pour mesurer la remédiation. L'article n'en utilise pas.

## Sorties

| Fichier | Contenu | Diffusion |
|---|---|---|
| `raw/*.json` | Données brutes par organisation | Confidentiel |
| `indicateurs-et-scores.csv` | Indicateurs, scores par dimension, IEG, IF, RE | Confidentiel |
| `fournisseurs.csv` | Fournisseurs DNS, messagerie, hébergement | Confidentiel |
| `publication/agregat-par-*.csv` | Moyennes et médianes par secteur, statut, groupe | Publiable |
| `publication/prevalence-indicateurs.csv` | Part des organisations touchées par chaque fragilité | Publiable |
| `publication/matrice-criticite-fragilite.csv` | Effectifs des quadrants | Publiable |
| `publication/dependances-concentration.csv` | HHI et parts des premiers fournisseurs | Publiable |
| `confidentiel/divulgation-*.csv` | Constats critiques par organisation | Jamais publié |
| `dictionnaire-indicateurs.json` | Libellé, dimension et composante de chaque indicateur | Publiable |

Les pondérations des indices sont dans `config.js` (`weights`) : pondération égale par défaut.

## Limites connues

- Shodan ne voit qu'une partie des services, avec un décalage dans le temps.
- La géolocalisation des adresses (via RIPEstat) est approximative pour les réseaux de diffusion de contenu (CDN).
- Le regroupement des fournisseurs par domaine enregistrable est approximatif pour certains suffixes.
- L'heuristique « sosie défensif » (mêmes serveurs de noms que le domaine légitime) peut se tromper dans les deux sens.

## Usage responsable

Cet outil est destiné à la recherche et à l'évaluation agrégée. Les résultats par organisation ne doivent pas être publiés ; les fragilités critiques relevées doivent faire l'objet d'une divulgation coordonnée auprès de l'autorité nationale compétente.

## Licence

MIT — voir `LICENSE`.
