# MCF Launcher — diffusion

Installateurs Windows signés du **MCF Launcher** (MCF Studio). Ce dépôt ne contient **aucun code du launcher** :
seulement les versions publiées, et l'outil qui les publie ici.

- Télécharger : onglet **Releases**, fichier `MCF-RP-Launcher_<version>_x64-setup.exe`.
- Mises à jour : automatiques depuis le launcher installé. Chaque installeur est signé ; le launcher refuse un
  paquet modifié ou d'une autre origine.

## Comment une version arrive ici

Le workflow [`diffusion.yml`](.github/workflows/diffusion.yml) tourne toutes les heures (et à la main). Il lit le
flux de mise à jour `https://rp.mcfstudio.fr/maj/launcher/latest.json`, télécharge l'installeur cité, vérifie sa
signature avec la clé publique de l'updater (minisign `4F157A612B6882EC`, écrite dans le workflow), puis crée la
release `v<version>` si elle manque. Une signature fausse, une autre clé ou un flux mal formé = aucune release.

Contrôles : [`outils/diffuser.py`](outils/diffuser.py) (Python, bibliothèque standard, et `openssl`). Release :
[`outils/release.sh`](outils/release.sh) (jeton du workflow seulement, aucun secret). Essais :
`V017=<dossier de la release v0.1.7> python3 outils/test_diffuser.py`.
