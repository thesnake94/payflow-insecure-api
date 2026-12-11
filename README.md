# PayFlow API — Projet DevSecOps ESIEA

PayFlow est une API FastAPI de démonstration qui utilise SQLite. Ce fork regroupe les correctifs, les sept workflows CI et le rapport de triage P0 à P4.

## Démarrer

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -v
python -m uvicorn app.main:app --port 8000
```

Sous PowerShell, active l’environnement avec `.\.venv\Scripts\Activate.ps1`. Une fois l’API lancée, la documentation est à [localhost:8000/docs](http://localhost:8000/docs).

- `PAYFLOW_DB_PATH` choisit le fichier SQLite. L’API initialise ses données de démonstration au premier lancement.
- `JWT_SIGNING_KEY` et `STRIPE_WEBHOOK_SECRET` sont réservées aux intégrations qui en auraient besoin. L’API actuelle n’en dépend pas.

### Conteneur

```bash
docker build --pull -t payflow:local .
docker run --rm --read-only --tmpfs /data:rw,uid=65532,gid=65532,mode=0700 \
  -p 127.0.0.1:8000:8000 payflow:local
```

Le conteneur tourne avec le UID/GID 65532. Le répertoire `/data` reçoit le fichier SQLite et son journal. Kubernetes utilise un `emptyDir` qui est recréé avec le pod.

## Contrôles GitHub Actions

| Workflow | Condition de blocage |
| --- | --- |
| `tests.yml` | Échec d’un test de contrat fonctionnel |
| `gitleaks.yml` | Secret dans les fichiers ou les refs Git récupérées |
| `trufflehog.yml` | Identifiant actif vérifié dans l’historique scanné, ou régression de la preuve de révocation |
| `semgrep.yml` | Résultat SAST hors suppression ciblée |
| `trivy-fs.yml` | Dépendance résolue avec vulnérabilité HIGH/CRITICAL corrigeable, ou rapport de triage obsolète |
| `trivy-image.yml` | Échec du démarrage avec racine en lecture seule ou vulnérabilité image HIGH/CRITICAL corrigeable |
| `checkov.yml` | Échec d’un contrôle Terraform ou Kubernetes hors exception explicitée |

Les résultats SARIF sont publiés dans [Security and quality](https://github.com/thesnake94/payflow-insecure-api/security/code-scanning). Les exécutions et leurs artefacts sont dans [GitHub Actions](https://github.com/thesnake94/payflow-insecure-api/actions).

## Reproduire le triage

```bash
python triage/prioritize.py
```

Le script compare `triage/vuln_export.json` à l’[export Trivy initial](triage/trivy_initial_report.json). Il régénère le [classement et la matrice P0 à P4](triage/report_p0_p4.md). Une priorité calculée à partir du scan brut est provisoire tant que l’équipe n’a pas confirmé le contexte, l’exploitabilité et les chemins d’exécution.

## Infrastructure

Les fichiers de `infra/` servent à l’audit du projet. Terraform demande un projet GCP avec les API requises, une clé Cloud KMS régionale et un bucket de logs compatible. Le déploiement Kubernetes suppose un namespace `production`, une image de release et un CNI qui applique `NetworkPolicy`. Le gateway autorisé porte le label `app=payflow-gateway` dans le même namespace.

Les décisions et les preuves de validation sont dans [DECISIONS.md](DECISIONS.md).
