# CryptoBox — TP 1 · Brique 1

Outil de cryptographie développé en Python (interface web Flask), **sans aucune bibliothèque de cryptographie**. Il implémente trois chiffres classiques : **César**, **Substitution** et **Transposition par colonnes**.

---

## 🚀 Installation et utilisation

### Prérequis

- Python 3.10+
- Flask : `pip install flask`

### Lancer l'outil

```bash
python crypto.py
```

Au démarrage, le script exécute automatiquement les **tests** (les 3 exemples du sujet), affiche la **résolution du challenge**, puis démarre le serveur web.

Ouvrez ensuite votre navigateur sur : **http://localhost:5000**

### Interface

L'interface propose trois panneaux, un par chiffre. Dans chacun :

1. Saisissez le **texte** (majuscules A–Z, sans espace ni accent — tout est nettoyé automatiquement) ;
2. Saisissez la **clé** (selon le chiffre) ;
3. Cliquez sur **Chiffrer** ou **Déchiffrer** ; le résultat s'affiche en dessous.

Le panneau César possède en plus un bouton **Force brute** qui teste les 25 clés et affiche les 25 décodages.

### Tests automatiques

```bash
python crypto.py
```

affiche d'abord :

```
=== Tests CryptoBox ===
  [OK  ] César k=3, BONJOUR: ERQMRXU (attendu ERQMRXU)
  [OK  ] Substitution QWERTY…, ATTAQUE: QZZQJXT (attendu QZZQJXT)
  [OK  ] Transposition PORTE, RENDEZVOUSAMIDI: ESIEVMRZANOIDUD (attendu ESIEVMRZANOIDUD)
```

Si un test échoue, le serveur ne démarre pas.

---

## 📖 Explication des chiffres

### 1. Chiffre de César

Le message est décalé dans l'alphabet d'un nombre fixe de positions, la clé `k`.

**Formule :** `C = (M + k) mod 26`

- `M` = rang de la lettre du message (A=0, B=1, …, Z=25)
- `C` = rang de la lettre chiffrée

**Exemple (k = 3) :** `BONJOUR` → `ERQMRXU` (B→E, O→R, N→Q, …)

Le déchiffrement utilise simplement `-k` : `M = (C − k) mod 26`.

La **force brute** teste les 25 clés possibles (k = 1 à 25) : seule une clé produit un texte lisible.

![Interface César](screenshots/ceaser.png)

### 2. Substitution

Chaque lettre du message est remplacée par une autre lettre, définie par un **alphabet de substitution** de 26 lettres (la clé).

**Convention :** A est remplacé par la **1re** lettre de la clé, B par la **2e**, C par la **3e**, etc.

**Exemple :** clé `QWERTYUIOPASDFGHJKLZXCVBNM`

| Plaintext | A | T | T | A | Q | U | E |
|---|---|---|---|---|---|---|---|
| Chiffré | Q | Z | Z | Q | J | X | T |

`ATTAQUE` → `QZZQJXT`

Le déchiffrement applique la table inverse : la 1re lettre de la clé devient A, la 2e devient B, etc.

![Interface Substitution](screenshots/substitution.png)

### 3. Transposition par colonnes

Ce chiffre **ne change pas les lettres** : il réorganise leur ordre. Le message est écrit en lignes sous le mot-clé.

**Méthode :**

1. Écrire le message en lignes, une lettre par case, sous le mot-clé (nombre de colonnes = longueur du mot-clé) ;
2. Compléter la **dernière ligne par des X** si elle est incomplète ;
3. Numéroter les colonnes dans l'**ordre alphabétique des lettres du mot-clé** ;
4. Lire chaque colonne **de haut en bas**, dans cet ordre.

**Exemple :** mot-clé `PORTE`, message `RENDEZVOUSAMIDI`

| | P | O | R | T | E |
|---|---|---|---|---|---|
| | R | E | N | D | E |
| | Z | V | O | U | S |
| | A | M | I | D | I |
| | X | X | X | X | X |

Ordre alphabétique des colonnes : E(1) < O(2) < P(3) < R(4) < T(5) → on lit la colonne 1, puis 2, 3, 4, 5 :

`ESIE` + `VMRZ` + `A` + `NOID` + `UD` = **`ESIEVMRZANOIDUD`**

Le déchiffrement reconstruit la grille colonne par colonne puis relit ligne par ligne.

![Interface Transposition](screenshots/transposition.png)

---

## 🏁 Challenge — binôme 15

Le message intercepté `ARJJCHHRNN` a été chiffré en trois couches, dans cet ordre :

1. **Transposition** — mot-clé `LIVRE`
2. **Substitution** — clé `XCFOMVNEKSGRWYZTJQDLBHAUIP`
3. **César** — clé `k` secrète

Pour déchiffrer, on retire les couches dans l'ordre **inverse** : César d'abord (force brute sur les 25 clés), puis substitution, puis transposition.

La fonction `solve_challenge()` automatise la procédure. Le résultat lisible apparaît pour **k = 23** :

```
k=23  =>  CERISIERXX
```

Les 8 premières lettres forment le flag :

```
BSD{CERISIER}
```

---

## 📁 Structure du projet

```
TP1/
├── crypto.py          # Tout le code : chiffres, tests, challenge, interface Flask
├── README.md          # Ce fichier
└── screenshots/
    ├── ceaser.png         # Interface César
    ├── substitution.png   # Interface Substitution
    └── transposition.png  # Interface Transposition
```

---

## Conventions respectées

- Lettres **majuscules A–Z** uniquement, sans espaces ni accents
- César : `C = (M + k) mod 26`
- Substitution : clé = alphabet de 26 lettres (A → 1re lettre, B → 2e, …)
- Transposition : grille complétée par des X, colonnes lues par ordre alphabétique du mot-clé
- **Aucune bibliothèque de cryptographie** — tout est codé à la main
