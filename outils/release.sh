#!/bin/bash
# Release v<version> de CE dépôt, à partir du dossier préparé par outils/diffuser.py (diffusion.yml).
#
#   GITHUB_REPOSITORY=MCF-Studio/mcf-launcher-releases GH_TOKEN=… bash outils/release.sh <dossier>
#
# Idempotent : release absente = créée (installeur, .sig, latest.json, notes) ; release présente mais incomplète
# (envoi interrompu) = fichiers manquants ajoutés ; release complète = rien. Un fichier déjà présent n'est jamais
# remplacé (le VPS refuse déjà un autre installeur sous un numéro publié).
set -euo pipefail
sortie=$1
depot=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY absent}
version=$(tr -d '\r\n' <"$sortie/version.txt")
[[ "$version" =~ ^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$ ]] \
    || { echo "::error::version illisible dans $sortie/version.txt"; exit 1; }
tag="v$version"
installeur="MCF-RP-Launcher_${version}_x64-setup.exe"
fichiers=("$sortie/$installeur" "$sortie/$installeur.sig" "$sortie/latest.json")
for fichier in "${fichiers[@]}" "$sortie/notes.txt"; do
    [[ -s "$fichier" ]] || { echo "::error::fichier absent ou vide : $fichier"; exit 1; }
done

erreur=$(mktemp)
trap 'rm -f "$erreur"' EXIT
if presents=$(gh release view "$tag" --repo "$depot" --json assets --jq '.assets[].name' 2>"$erreur"); then
    manquants=()
    for fichier in "${fichiers[@]}"; do
        grep -qxF -- "$(basename "$fichier")" <<<"$presents" || manquants+=("$fichier")
    done
    if (( ${#manquants[@]} == 0 )); then
        echo "Release $tag déjà complète : rien à faire."
        exit 0
    fi
    echo "Release $tag incomplète : ajout de ${manquants[*]##*/}"
    gh release upload "$tag" "${manquants[@]}" --repo "$depot"
elif grep -qi "release not found" "$erreur"; then
    gh release create "$tag" "${fichiers[@]}" --repo "$depot" --title "MCF-RP Launcher $version" \
        --notes-file "$sortie/notes.txt"
    echo "Release $tag créée."
else
    echo "::error::lecture de la release $tag impossible :"
    cat "$erreur" >&2
    exit 1
fi
