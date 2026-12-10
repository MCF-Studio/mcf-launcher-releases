#!/usr/bin/env python3
"""Essais de outils/diffuser.py et outils/release.sh. Aucun accès au réseau : faux flux servi sur 127.0.0.1.

    python3 outils/test_diffuser.py                      (fausse clé faite par openssl)
    V017=<dossier> python3 outils/test_diffuser.py       (+ vraie release v0.1.7 : latest.json et installeur)

release.sh est essayé avec un faux `gh` (journal des appels) ; il demande bash (Git Bash sous Windows).
"""
import base64
import hashlib
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

ICI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ICI)
import diffuser  # noqa: E402

V017 = os.environ.get("V017", "")
CLE_UPDATER = "RWTsgmgrYXoVT/PiGO13l4lqmC4zzYXcJN/7PzfMHp1C/DgOZykTIeFK"


class FausseCle:
    """Clé minisign Ed25519 jetable, faite et utilisée par openssl."""

    def __init__(self, dossier):
        self.prive = os.path.join(dossier, "cle.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", self.prive], check=True,
                       capture_output=True)
        der = subprocess.run(["openssl", "pkey", "-in", self.prive, "-pubout", "-outform", "DER"], check=True,
                             capture_output=True).stdout
        self.identifiant = bytes(range(1, 9))
        self.publique = base64.b64encode(b"Ed" + self.identifiant + der[-32:]).decode()
        self.dossier = dossier

    def signer_brut(self, message):
        chemin = os.path.join(self.dossier, "a-signer")
        with open(chemin, "wb") as fichier:
            fichier.write(message)
        return subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", self.prive, "-rawin", "-in", chemin],
                              check=True, capture_output=True).stdout

    def signer(self, donnees, commentaire, algo=b"ED"):
        """Signature minisign (texte), préhachée par défaut ; `algo=b"Ed"` = ancien format non préhaché."""
        message = hashlib.blake2b(donnees, digest_size=64).digest() if algo == b"ED" else donnees
        signature = self.signer_brut(message)
        globale = self.signer_brut(signature + commentaire.encode())
        return "\n".join([
            "untrusted comment: signature from tauri secret key",
            base64.b64encode(algo + self.identifiant + signature).decode(),
            "trusted comment: " + commentaire,
            base64.b64encode(globale).decode(),
        ]) + "\n"


class Serveur:
    """Sert un dossier sur 127.0.0.1 ; `/redirige/*` répond 302."""

    def __init__(self, dossier):
        class Gestionnaire(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, directory=dossier, **kwargs)

            def log_message(self, format, *args):  # noqa: A002
                del format, args

            def do_GET(self):
                if self.path.startswith("/redirige/"):
                    self.send_response(302)
                    self.send_header("Location", "/latest.json")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                super().do_GET()

        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Gestionnaire)
        self.base = f"http://127.0.0.1:{self.http.server_address[1]}"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def fermer(self):
        self.http.shutdown()
        self.http.server_close()


def flux(version, signature, base, **autres):
    fiche = {"version": version, "notes": "Notes d'essai.", "pub_date": "2026-12-10T08:00:00Z",
             "platforms": {"windows-x86_64": {
                 "signature": base64.b64encode(signature.encode()).decode(),
                 "url": f"{base}/MCF-RP-Launcher_{version}_x64-setup.exe"}}}
    fiche.update(autres)
    return json.dumps(fiche).encode()


class Essais(unittest.TestCase):
    def setUp(self):
        self.dossier = tempfile.mkdtemp(prefix="diffuser-")
        self.servi = os.path.join(self.dossier, "servi")
        os.makedirs(self.servi)
        self.serveur = Serveur(self.servi)
        self.cle = FausseCle(self.dossier)
        self.n = 0

    def tearDown(self):
        self.serveur.fermer()
        shutil.rmtree(self.dossier, ignore_errors=True)

    def poser(self, nom, donnees):
        with open(os.path.join(self.servi, nom), "wb") as fichier:
            fichier.write(donnees)

    def lancer(self, cle=None, chemin="latest.json"):
        self.n += 1
        sortie = os.path.join(self.dossier, f"sortie-{self.n}")
        version = diffuser.diffuser(f"{self.serveur.base}/{chemin}", diffuser.lire_cle(cle or self.cle.publique),
                                    sortie, essai_local=True)
        return version, sortie

    def refus(self, attendu, **options):
        with self.assertRaises(diffuser.Refus) as contexte:
            self.lancer(**options)
        self.assertIn(attendu, str(contexte.exception))
        self.assertFalse(os.path.exists(os.path.join(self.dossier, f"sortie-{self.n}")), "sortie écrite après un refus")

    def installeur_signe(self, version, contenu=b"MZ" + b"\0" * 5000, nom_signe=None, algo=b"ED"):
        nom = f"MCF-RP-Launcher_{version}_x64-setup.exe"
        commentaire = f"timestamp:1793861785\tfile:{nom_signe or f'MCF-RP Launcher_{version}_x64-setup.exe'}"
        signature = self.cle.signer(contenu, commentaire, algo)
        self.poser(nom, contenu)
        self.poser("latest.json", flux(version, signature, self.serveur.base))
        return contenu, signature

    def test_flux_correct(self):
        contenu, signature = self.installeur_signe("1.2.3")
        version, sortie = self.lancer()
        self.assertEqual(version, "1.2.3")
        nom = "MCF-RP-Launcher_1.2.3_x64-setup.exe"
        self.assertEqual(sorted(os.listdir(sortie)), sorted([nom, nom + ".sig", "latest.json", "notes.txt", "version.txt"]))
        with open(os.path.join(sortie, nom), "rb") as fichier:
            self.assertEqual(fichier.read(), contenu)
        with open(os.path.join(sortie, nom + ".sig"), encoding="ascii") as fichier:
            self.assertEqual(base64.b64decode(fichier.read()).decode(), signature)
        with open(os.path.join(sortie, "notes.txt"), encoding="utf-8") as fichier:
            self.assertEqual(fichier.read(), "Notes d'essai.\n")

    def test_installeur_modifie(self):
        contenu, _ = self.installeur_signe("1.2.3")
        self.poser("MCF-RP-Launcher_1.2.3_x64-setup.exe", contenu[:-1] + b"\1")
        self.refus("signature fausse")

    def test_commentaire_modifie(self):
        _, signature = self.installeur_signe("1.2.3")
        lignes = signature.split("\n")
        lignes[2] += "x"
        self.poser("latest.json", flux("1.2.3", "\n".join(lignes), self.serveur.base))
        self.refus("signature fausse")

    def test_autre_cle(self):
        self.installeur_signe("1.2.3")
        self.refus("autre clé", cle=CLE_UPDATER)

    def test_signature_non_prehachee(self):
        self.installeur_signe("1.2.3", algo=b"Ed")
        self.refus("non préhachée")

    def test_ancien_installeur_sous_un_numero_plus_recent(self):
        self.installeur_signe("1.2.4", nom_signe="MCF-RP Launcher_1.2.3_x64-setup.exe")
        self.refus("vise un autre fichier")

    def test_pas_un_programme_windows(self):
        self.installeur_signe("1.2.3", contenu=b"#!/bin/sh\n")
        self.refus("pas un programme Windows")

    def test_flux_mal_forme(self):
        _, signature = self.installeur_signe("1.2.3")
        for attendu, octets in [
            ("champ inattendu", flux("1.2.3", signature, self.serveur.base, autre=1)),
            ("version illisible", flux("01.2.3", signature, self.serveur.base)),
            ("notes", flux("1.2.3", signature, self.serveur.base, notes="x" * 4001)),
            ("url inattendue", flux("1.2.3", signature, "https://ailleurs.example")),
            ("illisible", b"<html>"),
            ("plus de", b" " * (diffuser.FLUX_MAX + 1)),
        ]:
            self.poser("latest.json", octets)
            self.refus(attendu)

    def test_flux_absent_et_redirection(self):
        with self.assertRaises(diffuser.FluxAbsent):
            self.lancer()
        self.installeur_signe("1.2.3")
        self.refus("redirection refusée", chemin="redirige/latest.json")

    def test_https_seulement_hors_essai(self):
        with self.assertRaises(diffuser.Refus):
            diffuser.diffuser(f"{self.serveur.base}/latest.json", diffuser.lire_cle(self.cle.publique),
                              os.path.join(self.dossier, "x"))

    @unittest.skipUnless(V017, "V017 absent : vraie release v0.1.7 non essayée")
    def test_vraie_release_0_1_7(self):
        with open(os.path.join(V017, "latest.json"), "rb") as fichier:
            fiche = json.load(fichier)
        nom = "MCF-RP-Launcher_0.1.7_x64-setup.exe"
        fiche["platforms"]["windows-x86_64"]["url"] = f"{self.serveur.base}/{nom}"
        self.poser("latest.json", json.dumps(fiche).encode())
        shutil.copy(os.path.join(V017, nom), os.path.join(self.servi, nom))
        version, sortie = self.lancer(cle=CLE_UPDATER)
        self.assertEqual(version, "0.1.7")
        with open(os.path.join(sortie, nom + ".sig"), encoding="ascii") as fichier:
            self.assertEqual(fichier.read(), fiche["platforms"]["windows-x86_64"]["signature"])
        # Un octet changé : refus.
        with open(os.path.join(self.servi, nom), "r+b") as fichier:
            fichier.seek(-1, os.SEEK_END)
            dernier = fichier.read(1)
            fichier.seek(-1, os.SEEK_END)
            fichier.write(bytes([dernier[0] ^ 1]))
        self.refus("signature fausse", cle=CLE_UPDATER)


FAUX_GH = r"""#!/bin/bash
echo "gh $*" >>"$FAUX_GH_JOURNAL"
if [[ "$1 $2" == "release view" ]]; then
  case "$FAUX_GH_ETAT" in
    absente) echo "release not found" >&2; exit 1 ;;
    panne) echo "HTTP 502: Bad Gateway" >&2; exit 1 ;;
    incomplete) echo "MCF-RP-Launcher_1.2.3_x64-setup.exe" ;;
    complete) printf '%s\n' MCF-RP-Launcher_1.2.3_x64-setup.exe MCF-RP-Launcher_1.2.3_x64-setup.exe.sig latest.json ;;
  esac
fi
exit 0
"""


class EssaisRelease(unittest.TestCase):
    def setUp(self):
        self.dossier = tempfile.mkdtemp(prefix="release-")
        self.sortie = os.path.join(self.dossier, "sortie")
        os.makedirs(os.path.join(self.dossier, "bin"))
        os.makedirs(self.sortie)
        gh = os.path.join(self.dossier, "bin", "gh")
        with open(gh, "w", newline="\n") as fichier:
            fichier.write(FAUX_GH)
        os.chmod(gh, 0o755)
        nom = "MCF-RP-Launcher_1.2.3_x64-setup.exe"
        for fichier, texte in [(nom, "MZ"), (nom + ".sig", "c2ln"), ("latest.json", "{}"), ("notes.txt", "Notes\n"),
                               ("version.txt", "1.2.3\n")]:
            with open(os.path.join(self.sortie, fichier), "w", newline="\n") as f:
                f.write(texte)

    def tearDown(self):
        shutil.rmtree(self.dossier, ignore_errors=True)

    def lancer(self, etat):
        journal = os.path.join(self.dossier, f"journal-{etat}")
        bash = os.environ.get("BASH_ESSAI", "bash")
        env = dict(os.environ, FAUX_GH_ETAT=etat, FAUX_GH_JOURNAL=journal, GITHUB_REPOSITORY="MCF-Studio/essai",
                   PATH=os.path.join(self.dossier, "bin") + os.pathsep + os.environ["PATH"])
        resultat = subprocess.run([bash, os.path.join(ICI, "release.sh"), self.sortie], env=env, capture_output=True,
                                  text=True, check=False)
        appels = []
        if os.path.exists(journal):
            with open(journal, encoding="utf-8") as fichier:
                appels = fichier.read().splitlines()
        return resultat.returncode, [appel.split(" --")[0] for appel in appels], resultat.stdout + resultat.stderr

    def test_release_absente_creee(self):
        code, appels, sortie = self.lancer("absente")
        self.assertEqual(code, 0, sortie)
        self.assertEqual(appels[0], "gh release view v1.2.3")
        self.assertTrue(appels[1].startswith("gh release create v1.2.3 "), appels)
        self.assertEqual(len(appels), 2)

    def test_release_complete_rien(self):
        code, appels, sortie = self.lancer("complete")
        self.assertEqual(code, 0, sortie)
        self.assertEqual(appels, ["gh release view v1.2.3"])

    def test_release_incomplete_completee(self):
        code, appels, sortie = self.lancer("incomplete")
        self.assertEqual(code, 0, sortie)
        self.assertEqual(len(appels), 2, appels)
        self.assertTrue(appels[1].startswith("gh release upload v1.2.3 "), appels)
        self.assertNotIn("x64-setup.exe ", appels[1].split("upload v1.2.3 ")[1] + " ", "installeur déjà présent renvoyé")

    def test_panne_de_github_echec(self):
        code, appels, _ = self.lancer("panne")
        self.assertNotEqual(code, 0)
        self.assertEqual(appels, ["gh release view v1.2.3"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
