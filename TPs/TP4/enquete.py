# -*- coding: utf-8 -*-
"""Enquête TP4 : identification du coupable et déchiffrement du message.

Le programme applique exactement la fonction de score de l'énoncé, classe
les suspects, applique le seuil 0,60, puis déchiffre le message Vigenère avec
la clé du coupable (le nom de sa team). Il annote aussi l'empreinte du
coupable à l'endroit où la trace a été prise.
"""

import glob
import os
import re

import cv2
import numpy as np

SEUIL = 0.60

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TRACE_PATH = os.path.join(BASE_DIR, "images", "trace.png")
DOSSIER_EMPREINTES = os.path.join(BASE_DIR, "images", "fingerprints")

MESSAGE_CHIFFRE = """AM QFIV WJRZH MFX SIIG UBR RWATZR, II TZ
QWSJGM ZGB QECA HO BRXT. TZ QWQI TAO YMSXP."""


def score(trace, empreinte):
    """Fonction de score imposée par l'énoncé."""
    t = cv2.resize(trace, None, fx=0.5, fy=0.5)
    e = cv2.resize(empreinte, None, fx=0.5, fy=0.5)
    h, w = t.shape
    meilleur = -1
    for angle in range(-60, 61, 3):
        M = cv2.getRotationMatrix2D((w / 2, h / 2), angle, 1)
        r = cv2.warpAffine(t, M, (w, h), borderMode=cv2.BORDER_REPLICATE)
        centre = r[h // 4:3 * h // 4, w // 4:3 * w // 4]
        res = cv2.matchTemplate(e, centre, cv2.TM_CCOEFF_NORMED)
        meilleur = max(meilleur, res.max())
    return meilleur


def meilleur_alignement(trace, empreinte):
    """Renvoie (score, angle, x, y) du meilleur alignement, en coordonnées
    de l'image d'empreinte originale (pas celle réduite de moitié)."""
    t = cv2.resize(trace, None, fx=0.5, fy=0.5)
    e = cv2.resize(empreinte, None, fx=0.5, fy=0.5)
    h, w = t.shape
    meilleur = (-1, 0, 0, 0)
    for angle in range(-60, 61, 3):
        M = cv2.getRotationMatrix2D((w / 2, h / 2), angle, 1)
        r = cv2.warpAffine(t, M, (w, h), borderMode=cv2.BORDER_REPLICATE)
        centre = r[h // 4:3 * h // 4, w // 4:3 * w // 4]
        res = cv2.matchTemplate(e, centre, cv2.TM_CCOEFF_NORMED)
        _, max_val, _, max_loc = cv2.minMaxLoc(res)
        if max_val > meilleur[0]:
            meilleur = (max_val, angle, max_loc[0] * 2, max_loc[1] * 2)
    return meilleur


def dechiffrer_vigenere(texte, cle):
    """Déchiffrement Vigenère : les caractères non alphabétiques sont
    conservés et ne consomment pas la clé."""
    cle = [c for c in cle.upper() if c.isalpha()]
    if not cle:
        raise ValueError("La clé de Vigenère est vide.")
    resultat = []
    j = 0
    for c in texte:
        if c.isalpha():
            base = ord("A")
            p = (ord(c.upper()) - base - (ord(cle[j % len(cle)]) - base)) % 26
            resultat.append(chr(base + p))
            j += 1
        else:
            resultat.append(c)
    return "".join(resultat)


def extraire_code(phrase):
    """Récupère le code après « LE CODE EST »."""
    match = re.search(r"LE CODE EST\s+([A-Z0-9]+)", phrase.upper())
    if not match:
        raise ValueError("Le code n'a pas été trouvé dans la phrase déchiffrée.")
    return match.group(1)


def annoter_empreinte(nom_coupable, detail):
    """Dessine sur l'empreinte du coupable le rectangle correspondant à la
    zone où la trace a été prise. Renvoie le chemin de l'image annotée."""
    chemin = os.path.join(DOSSIER_EMPREINTES, f"{nom_coupable}.png")
    image = cv2.imread(chemin, cv2.IMREAD_GRAYSCALE)
    if image is None:
        raise FileNotFoundError(chemin)

    score_val, angle, x, y = detail
    # La zone comparée fait 75x75 dans l'image réduite de moitié,
    # soit 150x150 dans l'image originale.
    taille = 150

    annotated = cv2.cvtColor(image, cv2.COLOR_GRAY2BGR)
    cv2.rectangle(annotated, (x, y), (x + taille, y + taille), (0, 180, 0), 3)

    centre = (x + taille // 2, y + taille // 2)
    cv2.drawMarker(annotated, centre, (0, 0, 255), cv2.MARKER_CROSS, 22, 2)

    libelle = f"Trace prise ici (score {score_val:.3f}, {angle} deg)"
    (tw, th), _ = cv2.getTextSize(libelle, cv2.FONT_HERSHEY_SIMPLEX, 0.6, 2)
    lx = max(5, min(x, annotated.shape[1] - tw - 10))
    ly = max(25, y - 10)
    cv2.rectangle(annotated, (lx - 5, ly - th - 6),
                  (lx + tw + 5, ly + 6), (0, 180, 0), -1)
    cv2.putText(annotated, libelle, (lx, ly),
                cv2.FONT_HERSHEY_SIMPLEX, 0.6, (255, 255, 255), 2, cv2.LINE_AA)

    sortie = os.path.join(BASE_DIR, "images", f"{nom_coupable}_annotee.png")
    cv2.imwrite(sortie, annotated)
    return sortie


def main():
    trace = cv2.imread(TRACE_PATH, cv2.IMREAD_GRAYSCALE)
    if trace is None:
        raise SystemExit(f"Impossible de charger la trace : {TRACE_PATH}")

    resultats = []
    for chemin in sorted(glob.glob(os.path.join(DOSSIER_EMPREINTES, "*"))):
        empreinte = cv2.imread(chemin, cv2.IMREAD_GRAYSCALE)
        if empreinte is None:
            print(f"Impossible de lire : {chemin}")
            continue
        nom = os.path.splitext(os.path.basename(chemin))[0]
        resultats.append((score(trace, empreinte), nom))

    resultats.sort(reverse=True)

    print(f"Seuil utilisé : {SEUIL:.2f}")
    print(f"Nombre de suspects : {len(resultats)}\n")
    print(f"{'Rang':>4}  {'Empreinte':<14} {'Score':>8}  Verdict")
    for rang, (s, nom) in enumerate(resultats, 1):
        verdict = "SUSPECT (> 0,60)" if s > SEUIL else ""
        print(f"{rang:>4}  {nom:<14} {s:8.4f}  {verdict}")

    coupables = [(s, nom) for s, nom in resultats if s > SEUIL]
    print()
    if not coupables:
        print("Aucun score ne dépasse 0,60 : faux doigt.")
        print("Réponse à « Enquête ; Le code » : INCONNU")
        return

    score_coupable, nom_coupable = coupables[0]
    print(f"Coupable : {nom_coupable} (score {score_coupable:.4f})")
    print(f"Clé de Vigenère : {nom_coupable}")

    phrase = dechiffrer_vigenere(MESSAGE_CHIFFRE, nom_coupable)
    code = extraire_code(phrase)

    print("\nMessage déchiffré :")
    print(phrase)
    print(f"\nCode : {code}")
    print(f"Réponse possible : {code}  ou  BSD{{{code}}}  ou la phrase complète.")

    chemin_image = annoter_empreinte(
        nom_coupable,
        meilleur_alignement(trace, cv2.imread(
            os.path.join(DOSSIER_EMPREINTES, f"{nom_coupable}.png"),
            cv2.IMREAD_GRAYSCALE,
        )),
    )
    print(f"\nEmpreinte annotée : {os.path.relpath(chemin_image, BASE_DIR)}")


if __name__ == "__main__":
    main()
