#!/usr/bin/env python3
"""Lit le flux de mise à jour du MCF Launcher, vérifie l'installeur cité et prépare les fichiers d'une release.

    python3 outils/diffuser.py --flux <URL de latest.json> --cle <clé publique minisign> --sortie <dossier>

Appelé par .github/workflows/diffusion.yml (« tirer » : ce dépôt public lit le flux publié sur le VPS ; le dépôt
privé du launcher n'a aucun droit ici). Bibliothèque standard de Python et `openssl` (Ed25519) seulement.

Contrôles (mêmes règles que `mcf-rtl-publish --flux launcher` sur le VPS, et que l'updater du launcher) :
- latest.json ≤ 64 Kio, champs connus seulement, version x.y.z, notes ≤ 4000 caractères, une seule plateforme
  `windows-x86_64` avec `signature` et `url` seulement, url = <dossier du flux>/MCF-RP-Launcher_<version>_x64-setup.exe ;
- installeur ≤ 200 Mo, programme Windows (MZ) ;
- signature minisign PRÉHACHÉE (ED, BLAKE2b-512) par la clé donnée, et signature du commentaire de confiance ;
- le commentaire de confiance (signé) nomme un fichier `…_<version>_x64-setup.exe` : un ancien installeur signé ne
  passe pas sous un numéro plus récent.
HTTPS seulement, aucune redirection suivie (sauf --essai-local : http://127.0.0.1, pour les essais).

Sortie (dans --sortie) : l'installeur, son .sig (texte de la signature, comme le bundle de Tauri), latest.json
(octets reçus), notes.txt, version.txt. Codes de sortie : 0 = vérifié ; 3 = flux absent (404 : aucun launcher
publié) ; 1 = refus (rien n'est écrit dans --sortie).
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

FLUX_MAX = 64 * 1024
INSTALLEUR_MAX = 200 * 1024 * 1024
NOTES_MAX = 4000
SIGNATURE_MAX = 4096
RE_SEMVER = re.compile(r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})")
RE_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})")
# En-tête DER d'une clé publique Ed25519 (SubjectPublicKeyInfo, RFC 8410), suivi des 32 octets de la clé.
SPKI_ED25519 = bytes.fromhex("302a300506032b6570032100")


class Refus(Exception):
    pass


class FluxAbsent(Exception):
    pass


class SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002 (signature imposée)
        del fp, msg, headers, newurl
        raise Refus(f"redirection refusée ({code}) : {req.full_url}")


def propre(texte, longueur=120):
    """Texte venu du réseau, sans caractère de contrôle, coupé : sûr pour le journal du workflow."""
    return "".join(c if c.isprintable() else "?" for c in str(texte))[:longueur]


def controler_url(url, essai_local):
    morceaux = urllib.parse.urlsplit(url)
    if morceaux.scheme == "https" and morceaux.hostname:
        return
    if essai_local and morceaux.scheme == "http" and morceaux.hostname == "127.0.0.1":
        return
    raise Refus(f"adresse refusée (https seulement) : {propre(url)}")


def telecharger(url, maximum, essai_local, absent_permis=False):
    controler_url(url, essai_local)
    ouvreur = urllib.request.build_opener(SansRedirection)
    requete = urllib.request.Request(url, headers={"User-Agent": "mcf-launcher-releases", "Cache-Control": "no-cache"})
    try:
        with ouvreur.open(requete, timeout=60) as reponse:
            donnees = reponse.read(maximum + 1)
    except urllib.error.HTTPError as erreur:
        if erreur.code == 404 and absent_permis:
            raise FluxAbsent() from None
        raise Refus(f"{propre(url)} : réponse {erreur.code}") from None
    except (urllib.error.URLError, OSError) as erreur:
        raise Refus(f"{propre(url)} : injoignable ({propre(erreur, 80)})") from None
    if len(donnees) > maximum:
        raise Refus(f"{propre(url)} : plus de {maximum} octets")
    return donnees


def lire_cle(texte):
    """Clé publique minisign Ed25519 (ligne base64 « RW… ») → (identifiant 8 octets, clé 32 octets)."""
    try:
        brut = base64.b64decode(texte.strip(), validate=True)
    except ValueError:
        raise Refus("clé publique illisible") from None
    if len(brut) != 42 or brut[:2] != b"Ed":
        raise Refus("clé publique inattendue (minisign Ed25519 attendue)")
    return brut[2:10], brut[10:]


def id_cle(brut):
    """Identifiant de clé comme minisign l'affiche (entier petit-boutiste, en hexadécimal)."""
    return brut[::-1].hex().upper()


def ed25519_valide(cle, signature, message):
    """Vérification Ed25519 par openssl (aucune dépendance Python)."""
    with tempfile.TemporaryDirectory() as dossier:
        chemins = {nom: os.path.join(dossier, nom) for nom in ("cle.der", "signature", "message")}
        for nom, donnees in (("cle.der", SPKI_ED25519 + cle), ("signature", signature), ("message", message)):
            with open(chemins[nom], "wb") as fichier:
                fichier.write(donnees)
        resultat = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", chemins["cle.der"], "-rawin",
             "-in", chemins["message"], "-sigfile", chemins["signature"]],
            capture_output=True, check=False,
        )
    return resultat.returncode == 0


def verifier_signature(installeur, texte, cle):
    """Signature minisign préhachée de l'installeur. Rend le commentaire de confiance (vérifié)."""
    identifiant_attendu, cle_publique = cle
    lignes = [ligne.rstrip("\r") for ligne in texte.split("\n")]
    if (
        len(lignes) < 4
        or any(lignes[4:])
        or not lignes[0].startswith("untrusted comment:")
        or not lignes[2].startswith("trusted comment: ")
    ):
        raise Refus("signature illisible")
    try:
        brut = base64.b64decode(lignes[1], validate=True)
        globale = base64.b64decode(lignes[3], validate=True)
    except ValueError:
        raise Refus("signature illisible") from None
    if len(brut) != 74 or len(globale) != 64:
        raise Refus("signature illisible")
    if brut[:2] != b"ED":
        raise Refus("signature non préhachée : l'updater du launcher la refuse aussi")
    identifiant, signature = brut[2:10], brut[10:]
    if identifiant != identifiant_attendu:
        raise Refus(f"signée par une autre clé ({id_cle(identifiant)} au lieu de {id_cle(identifiant_attendu)})")
    commentaire = lignes[2][len("trusted comment: "):].encode("utf-8")
    empreinte = hashlib.blake2b(installeur, digest_size=64).digest()
    if not ed25519_valide(cle_publique, signature, empreinte) or not ed25519_valide(
        cle_publique, globale, signature + commentaire
    ):
        raise Refus("signature fausse")
    return commentaire.decode("utf-8")


def controler_flux(octets, url_flux):
    """Contrôle latest.json. Rend (version, notes, nom de l'installeur, url, texte de la signature)."""
    try:
        fiche = json.loads(octets.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Refus("latest.json illisible") from None
    if not isinstance(fiche, dict):
        raise Refus("latest.json : objet attendu")
    inattendus = set(fiche) - {"version", "notes", "pub_date", "platforms"}
    if inattendus:
        raise Refus(f"latest.json : champ inattendu « {propre(sorted(inattendus)[0], 40)} »")
    version = fiche.get("version")
    if not isinstance(version, str) or not RE_SEMVER.fullmatch(version):
        raise Refus(f"latest.json : version illisible ({propre(version, 40)}, x.y.z attendu)")
    notes = fiche.get("notes", "")
    if not isinstance(notes, str) or len(notes) > NOTES_MAX:
        raise Refus(f"latest.json : « notes » doit être un texte de {NOTES_MAX} caractères au plus")
    date = fiche.get("pub_date")
    if date is not None and (not isinstance(date, str) or not RE_DATE.fullmatch(date)):
        raise Refus("latest.json : « pub_date » illisible (RFC 3339 attendu)")
    plateformes = fiche.get("platforms")
    if not isinstance(plateformes, dict) or set(plateformes) != {"windows-x86_64"}:
        raise Refus("latest.json : « platforms » doit contenir windows-x86_64 seulement")
    entree = plateformes["windows-x86_64"]
    if not isinstance(entree, dict) or set(entree) != {"signature", "url"}:
        raise Refus("latest.json : windows-x86_64 doit contenir « signature » et « url » seulement")
    installeur = f"MCF-RP-Launcher_{version}_x64-setup.exe"
    url = url_flux.rsplit("/", 1)[0] + "/" + installeur
    if entree["url"] != url:
        raise Refus(f"latest.json : url inattendue : {propre(entree['url'])} (attendue : {url})")
    signature = entree["signature"]
    try:
        if not isinstance(signature, str) or len(signature) > SIGNATURE_MAX:
            raise ValueError
        texte = base64.b64decode(signature, validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        raise Refus("latest.json : signature illisible") from None
    return version, notes, installeur, url, signature, texte


def diffuser(url_flux, cle, sortie, essai_local=False):
    if os.path.lexists(sortie):
        raise Refus(f"le dossier de sortie existe déjà : {sortie}")
    octets = telecharger(url_flux, FLUX_MAX, essai_local, absent_permis=True)
    version, notes, nom, url, signature, texte = controler_flux(octets, url_flux)
    installeur = telecharger(url, INSTALLEUR_MAX, essai_local)
    if installeur[:2] != b"MZ":
        raise Refus(f"{nom} n'est pas un programme Windows")
    commentaire = verifier_signature(installeur, texte, cle)
    signe = [champ[5:] for champ in commentaire.split("\t") if champ.startswith("file:")]
    if len(signe) != 1 or not signe[0].endswith(f"_{version}_x64-setup.exe"):
        raise Refus(f"{nom} : la signature vise un autre fichier ({propre(signe[0] if signe else 'aucun', 80)})")
    os.makedirs(sortie, exist_ok=False)
    for nom_fichier, donnees in (
        (nom, installeur),
        (nom + ".sig", signature.encode("ascii")),
        ("latest.json", octets),
        ("notes.txt", (notes.strip() or "Nouvelle version du launcher.").encode("utf-8") + b"\n"),
        ("version.txt", version.encode("ascii") + b"\n"),
    ):
        with open(os.path.join(sortie, nom_fichier), "xb") as fichier:
            fichier.write(donnees)
    print(f"Vérifié : launcher {version}, {len(installeur)} octets, SHA-256 {hashlib.sha256(installeur).hexdigest()}, "
          f"clé {id_cle(cle[0])}, fichier signé « {propre(signe[0], 80)} »")
    return version


def main():
    options = argparse.ArgumentParser(description="Vérifie le flux du MCF Launcher et prépare une release.")
    options.add_argument("--flux", required=True, help="URL de latest.json")
    options.add_argument("--cle", required=True, help="clé publique minisign de l'updater (ligne RW…)")
    options.add_argument("--sortie", required=True, help="dossier à créer (absent avant)")
    options.add_argument("--essai-local", action="store_true", help="permet http://127.0.0.1 (essais seulement)")
    args = options.parse_args()
    try:
        diffuser(args.flux, lire_cle(args.cle), args.sortie, args.essai_local)
    except FluxAbsent:
        print("Flux absent (404) : aucun launcher publié.")
        return 3
    except Refus as erreur:
        print(f"REFUS : {erreur}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
