# DC Security Kit

MU-plugin de sécurité WordPress de Digital Corner : surveillance d'intégrité, administrateurs, plugins, uploads, alertes, durcissement.

## Publier une nouvelle version

1. Modifier `dc-security-kit.php` et augmenter le numéro dans `define('DCSK_VERSION', 'x.y.z');` (et dans l'en-tête `Version:`).
2. Valider la modification sur `main`.
3. GitHub Actions vérifie la syntaxe, lance les tests, signe le fichier et publie la release.
4. Chaque site vérifie une fois par jour et installe la nouvelle version si la signature est valide.

Forcer la mise à jour d'un site : `wp dcsk update`.

## Sécurité

- La clé privée de signature est stockée uniquement dans le secret GitHub `DCSK_SIGNING_KEY`.
- Chaque site contient la clé publique et refuse toute version non signée, modifiée ou antérieure.
