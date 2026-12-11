# PayFlow — Priorisation P0 à P4

Score = contexte d’actif × sévérité × exploitabilité.

| Priorité | SLA | Mock enrichi | Trivy initial |
| --- | --- | ---: | ---: |
| P0 | < 24 h | 2 | 0 |
| P1 | 7 j | 2 | 0 |
| P2 | 30 j | 2 | 12 |
| P3 | 90 j | 3 | 16 |
| P4 | Clôturé / inatteignable | 3 | 0 |

## Du constat à la priorité

| Métadonnée | Mock | Trivy initial | Traitement |
| --- | --- | --- | --- |
| Contexte d’actif | Exposition renseignée | Exposition absente | PayFlow supposé critique et exposé (3) |
| Exploitation CISA KEV / PoC | Renseignée selon le cas | Aucune validation indépendante | Exploitabilité à qualifier, facteur provisoire de 1 |
| Atteignabilité | Renseignée selon le cas | Graphe d’appels absent | Confirmer sur le code et les usages avant tout passage à P4 |
| CVSS | Score renseigné | Facultatif et variable selon la source | Conserver le score disponible et la sévérité scanner |

Une alerte inatteignable du mock prend un facteur de 0, même si son CVSS atteint 10. Les priorités Trivy restent provisoires tant que le contexte et l’exploitabilité sont à confirmer.

## Classement du mock enrichi

| Priorité | SLA | Identifiant | Paquet | Version | Actif / cible | Sévérité | CVSS | Exploitabilité | Score |
| --- | --- | --- | --- | --- | --- | --- | ---: | --- | ---: |
| P0 | < 24 h | CVE-2024-24762 | python-multipart | 0.0.6 | payflow-auth-gateway | CRITICAL | 9.1 | CISA_KEV_EXPLOITED | 3 × 3 × 3 = 27 |
| P0 | < 24 h | CVE-2024-47874 | starlette | 0.35.1 | payflow-insecure-api | HIGH | 8.7 | CISA_KEV_EXPLOITED | 3 × 2 × 3 = 18 |
| P1 | 7 j | CVE-2024-37891 | urllib3 | 1.26.16 | payflow-backoffice-intranet | CRITICAL | 9.0 | PUBLIC_POC | 2 × 3 × 2 = 12 |
| P1 | 7 j | CVE-2024-34064 | jinja2 | 3.1.2 | payflow-insecure-api | HIGH | 7.5 | PUBLIC_POC | 3 × 2 × 2 = 12 |
| P2 | 30 j | CVE-2023-45803 | urllib3 | 1.26.16 | payflow-backoffice-intranet | HIGH | 7.1 | PUBLIC_POC | 2 × 2 × 2 = 8 |
| P2 | 30 j | CVE-2024-35195 | requests | 2.31.0 | payflow-insecure-api | HIGH | 7.4 | NO_KNOWN_EXPLOIT | 3 × 2 × 1 = 6 |
| P3 | 90 j | CVE-2024-22195 | jinja2 | 3.1.2 | payflow-billing-batch | HIGH | 7.2 | PUBLIC_POC | 1 × 2 × 2 = 4 |
| P3 | 90 j | CVE-2024-53981 | python-multipart | 0.0.6 | payflow-backoffice-intranet | MEDIUM | 5.3 | PUBLIC_POC | 2 × 1 × 2 = 4 |
| P3 | 90 j | CVE-2023-43804 | urllib3 | 1.26.16 | payflow-billing-batch | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 1 × 2 × 1 = 2 |
| P4 | Clôturé / inatteignable | CVE-2024-47081 | requests | 2.31.0 | payflow-billing-batch | LOW | 3.7 | NO_KNOWN_EXPLOIT | 1 × 1 × 1 = 1 |
| P4 | Clôturé / inatteignable | CVE-2024-3094 | xz-utils | 5.6.0 | payflow-insecure-api | CRITICAL | 10.0 | UNREACHABLE | 3 × 3 × 0 = 0 |
| P4 | Clôturé / inatteignable | CVE-2023-35116 | jackson-databind | 2.14.0 | payflow-backoffice-intranet | CRITICAL | 9.8 | UNREACHABLE | 2 × 3 × 0 = 0 |

## Classement du scan Trivy initial

| Priorité | SLA | Identifiant | Paquet | Version | Actif / cible | Sévérité | CVSS | Exploitabilité | Score |
| --- | --- | --- | --- | --- | --- | --- | ---: | --- | ---: |
| P2 | 30 j | CVE-2026-24486 | python-multipart | 0.0.6 | requirements.txt | HIGH | 8.6 | UNASSESSED | 3 × 2 × 1 = 6 |
| P2 | 30 j | CVE-2026-97687 | urllib3 | 1.26.16 | requirements.txt | HIGH | 8.1 | UNASSESSED | 3 × 2 × 1 = 6 |
| P2 | 30 j | CVE-2024-24762 | python-multipart | 0.0.6 | requirements.txt | HIGH | 7.5 | UNASSESSED | 3 × 2 × 1 = 6 |
| P2 | 30 j | CVE-2024-53981 | python-multipart | 0.0.6 | requirements.txt | HIGH | 7.5 | UNASSESSED | 3 × 2 × 1 = 6 |
| P2 | 30 j | CVE-2025-66418 | urllib3 | 1.26.16 | requirements.txt | HIGH | 7.5 | UNASSESSED | 3 × 2 × 1 = 6 |
| P2 | 30 j | CVE-2025-66471 | urllib3 | 1.26.16 | requirements.txt | HIGH | 7.5 | UNASSESSED | 3 × 2 × 1 = 6 |
| P2 | 30 j | CVE-2026-21441 | urllib3 | 1.26.16 | requirements.txt | HIGH | 7.5 | UNASSESSED | 3 × 2 × 1 = 6 |
| P2 | 30 j | CVE-2026-42561 | python-multipart | 0.0.6 | requirements.txt | HIGH | 7.5 | UNASSESSED | 3 × 2 × 1 = 6 |
| P2 | 30 j | CVE-2026-53539 | python-multipart | 0.0.6 | requirements.txt | HIGH | 7.5 | UNASSESSED | 3 × 2 × 1 = 6 |
| P2 | 30 j | CVE-2026-97689 | urllib3 | 1.26.16 | requirements.txt | HIGH | 7.5 | UNASSESSED | 3 × 2 × 1 = 6 |
| P2 | 30 j | CVE-2023-43804 | urllib3 | 1.26.16 | requirements.txt | HIGH | 5.9 | UNASSESSED | 3 × 2 × 1 = 6 |
| P2 | 30 j | CVE-2026-44431 | urllib3 | 1.26.16 | requirements.txt | HIGH | 5.3 | UNASSESSED | 3 × 2 × 1 = 6 |
| P3 | 90 j | CVE-2024-56201 | jinja2 | 3.1.2 | requirements.txt | MEDIUM | 8.8 | UNASSESSED | 3 × 1 × 1 = 3 |
| P3 | 90 j | CVE-2025-27516 | jinja2 | 3.1.2 | requirements.txt | MEDIUM | 8.8 | UNASSESSED | 3 × 1 × 1 = 3 |
| P3 | 90 j | CVE-2024-56326 | jinja2 | 3.1.2 | requirements.txt | MEDIUM | 7.8 | UNASSESSED | 3 × 1 × 1 = 3 |
| P3 | 90 j | CVE-2025-71176 | pytest | 8.0.0 | requirements.txt | MEDIUM | 6.8 | UNASSESSED | 3 × 1 × 1 = 3 |
| P3 | 90 j | CVE-2024-35195 | requests | 2.31.0 | requirements.txt | MEDIUM | 5.6 | UNASSESSED | 3 × 1 × 1 = 3 |
| P3 | 90 j | CVE-2024-22195 | jinja2 | 3.1.2 | requirements.txt | MEDIUM | 5.4 | UNASSESSED | 3 × 1 × 1 = 3 |
| P3 | 90 j | CVE-2024-34064 | jinja2 | 3.1.2 | requirements.txt | MEDIUM | 5.4 | UNASSESSED | 3 × 1 × 1 = 3 |
| P3 | 90 j | CVE-2024-47081 | requests | 2.31.0 | requirements.txt | MEDIUM | 5.3 | UNASSESSED | 3 × 1 × 1 = 3 |
| P3 | 90 j | CVE-2025-50181 | urllib3 | 1.26.16 | requirements.txt | MEDIUM | 5.3 | UNASSESSED | 3 × 1 × 1 = 3 |
| P3 | 90 j | CVE-2026-40347 | python-multipart | 0.0.6 | requirements.txt | MEDIUM | 5.3 | UNASSESSED | 3 × 1 × 1 = 3 |
| P3 | 90 j | CVE-2024-37891 | urllib3 | 1.26.16 | requirements.txt | MEDIUM | 4.4 | UNASSESSED | 3 × 1 × 1 = 3 |
| P3 | 90 j | CVE-2026-25645 | requests | 2.31.0 | requirements.txt | MEDIUM | 4.4 | UNASSESSED | 3 × 1 × 1 = 3 |
| P3 | 90 j | CVE-2023-45803 | urllib3 | 1.26.16 | requirements.txt | MEDIUM | 4.2 | UNASSESSED | 3 × 1 × 1 = 3 |
| P3 | 90 j | CVE-2026-53537 | python-multipart | 0.0.6 | requirements.txt | LOW | 3.7 | UNASSESSED | 3 × 1 × 1 = 3 |
| P3 | 90 j | CVE-2026-53538 | python-multipart | 0.0.6 | requirements.txt | LOW | 3.7 | UNASSESSED | 3 × 1 × 1 = 3 |
| P3 | 90 j | CVE-2026-53540 | python-multipart | 0.0.6 | requirements.txt | LOW | 3.7 | UNASSESSED | 3 × 1 × 1 = 3 |
