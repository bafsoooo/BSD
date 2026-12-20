# TP4 — Enquête : la trace sur la clé USB

## Réponse

**Enquête ; Le code : `KEFTA`**

(On peut aussi saisir `BSD{KEFTA}` ou la phrase complète déchiffrée.)

- **Coupable : `PIVOINE`** — score **0,8582** (> seuil 0,60)
- **Clé de Vigenère : `PIVOINE`**
- **Message déchiffré :**
  > LE VRAI SUJET EST DANS MON COFFRE, ET LE COFFRE EST DANS MA TETE. LE CODE EST KEFTA.

## Empreinte du coupable annotée (bonus)

Zone de l'empreinte `PIVOINE` où la trace a été prise : rotation **21°**,
score **0,8582**. Le rectangle vert et la croix rouge indiquent la zone
comparée par le programme.

![Empreinte de PIVOINE annotée — zone où la trace a été prise](images/PIVOINE_annotee.png)

## Programme

Le programme `enquete.py` applique exactement la fonction `score` de l'énoncé :

- chargement des images en niveaux de gris ;
- redimensionnement ×0,5 de la trace et de chaque empreinte ;
- rotations de la trace de −60° à +60° par pas de 3° ;
- comparaison du centre de la trace (la zone centrale 75×75 de l'image
  réduite, soit 150×150 dans l'image originale) avec `cv2.matchTemplate` et
  `cv2.TM_CCOEFF_NORMED` ;
- seuil de décision : **0,60** ;
- si un score dépasse 0,60, le nom de la team du coupable sert de clé pour
  déchiffrer le message Vigenère, puis le code est extrait après
  « LE CODE EST » ;
- si aucun score ne dépasse 0,60, le programme affiche `INCONNU` (faux doigt).

Exécution :

```bash
python enquete.py
```

Le programme génère aussi l'empreinte annotée
`images/PIVOINE_annotee.png`.

## Tableau de tous les scores

Seuil utilisé : **0,60**. Suspects testés : **48** fichiers image dans
`images/fingerprints/`.

| Rang | Empreinte | Score | > 0,60 ? |
|---:|---|---:|---|
| 1 | PIVOINE | 0.8582 | **oui** |
| 2 | MELEZE | 0.4950 | non |
| 3 | MELEZ | 0.4950 | non |
| 4 | ANIS | 0.4403 | non |
| 5 | BAMBOU | 0.4243 | non |
| 6 | GINGEMBRE | 0.4069 | non |
| 7 | LILAS | 0.3912 | non |
| 8 | BASILIC | 0.3871 | non |
| 9 | MUSCADE | 0.3847 | non |
| 10 | BOULEAU | 0.3799 | non |
| 11 | ROMARIN | 0.3764 | non |
| 12 | CERISIER | 0.3740 | non |
| 13 | TULIPE | 0.3542 | non |
| 14 | ACACIA | 0.3532 | non |
| 15 | CUMIN | 0.3342 | non |
| 16 | CYPRES | 0.3271 | non |
| 17 | PLATANE | 0.3221 | non |
| 18 | AMANDE | 0.3198 | non |
| 19 | ORCHIDEE | 0.3158 | non |
| 20 | CHENE | 0.3150 | non |
| 21 | FRAMBOISE | 0.3007 | non |
| 22 | SAFRAN | 0.3005 | non |
| 23 | POIVRIER | 0.2989 | non |
| 24 | NOYER | 0.2957 | non |
| 25 | FUSAIN | 0.2898 | non |
| 26 | CORIANDRE | 0.2885 | non |
| 27 | PEUPLIER | 0.2863 | non |
| 28 | GLYCINE | 0.2813 | non |
| 29 | FIGUIER | 0.2799 | non |
| 30 | MENTHE | 0.2793 | non |
| 31 | VANILLE | 0.2785 | non |
| 32 | TAMARIN | 0.2761 | non |
| 33 | PIMENT | 0.2721 | non |
| 34 | MIMOSA | 0.2719 | non |
| 35 | SAPIN | 0.2705 | non |
| 36 | ERABLE | 0.2651 | non |
| 37 | SEQUOIA | 0.2628 | non |
| 38 | NOISETTE | 0.2559 | non |
| 39 | ORANGER | 0.2533 | non |
| 40 | JASMIN | 0.2531 | non |
| 41 | EBENE | 0.2530 | non |
| 42 | LAVANDE | 0.2414 | non |
| 43 | CANNELLE | 0.2362 | non |
| 44 | COTON | 0.2357 | non |
| 45 | OLIVIER | 0.2330 | non |
| 46 | MYRTILLE | 0.2243 | non |
| 47 | PECHER | 0.2174 | non |
| 48 | CITRON | 0.0740 | non |

> Note : `MELEZ` et `MELEZE` sont deux fichiers strictement identiques
> (même empreinte SHA-256), d'où le même score. Ils comptent tous les deux
> dans la liste des fichiers, mais représentent la même empreinte.

## Piège rencontré : le faux jumeau

Le piège était le **faux jumeau** : une empreinte très ressemblante à la
trace, mais dont le score reste plus bas que celui du vrai coupable.

Ici, le meilleur faux jumeau est **`MELEZE`** (et son doublon `MELEZ`) avec
un score de **0,4950**. Son motif de crêtes ressemble à celui de la trace,
mais après rotation et comparaison du centre, il ne dépasse pas le seuil de
0,60. Le vrai coupable **`PIVOINE`** se distingue nettement avec **0,8582** :
c'est le seul score au-dessus du seuil.

Le piège du **faux doigt** a donc été écarté : puisqu'un score dépasse 0,60,
la trace appartient bien à un membre de la liste (et non à personne). Le
message a pu être déchiffré avec la clé `PIVOINE`.

## Détail du déchiffrement Vigenère

Texte chiffré :

```text
AM QFIV WJRZH MFX SIIG UBR RWATZR, II TZ
QWSJGM ZGB QECA HO BRXT. TZ QWQI TAO YMSXP.
```

Clé : `PIVOINE` (les espaces, virgules, points et retours à la ligne ne
consomment pas la clé).

Texte déchiffré :

```text
LE VRAI SUJET EST DANS MON COFFRE, ET LE
COFFRE EST DANS MA TETE. LE CODE EST KEFTA.
```

Code final : **`KEFTA`**.
