# CryptoBox — TP 2 · Brique 2

Module **Vigenère** et **casseur automatique**, écrit en Python avec une interface web Flask.

Ce TP continue **CryptoBox**, l'application commencée en séance 1 (TP1). Il ajoute :

- **Partie A** — chiffrer et déchiffrer un message avec une clé Vigenère ;
- **Partie B** — retrouver la clé d'un texte chiffré quand la longueur de clé est connue ;
- **Bonus** — retrouver la longueur de la clé quand elle est inconnue ;
- une interface web dans le même style que le TP1, avec l'analyse des **colonnes**.

Aucune bibliothèque de cryptographie n'est utilisée : tout le chiffrement, le déchiffrement et le cassage sont codés à la main. Flask sert uniquement à l'interface web.

---

## Sommaire

1. [Installation et lancement](#installation-et-lancement)
2. [L'interface](#linterface)
3. [Partie A — Vigenère et ses conventions](#partie-a--vigenère-et-ses-conventions)
4. [Partie B — casser Vigenère](#partie-b--casser-vigenère)
5. [Bonus — longueur de clé inconnue](#bonus--longueur-de-clé-inconnue)
6. [Challenge 1 et Challenge 2](#challenge-1-et-challenge-2)
7. [Tests et ligne de commande](#tests-et-ligne-de-commande)
8. [Structure du projet](#structure-du-projet)

---

## Installation et lancement

### Prérequis

- **Python 3.10+**
- **Flask** (seule dépendance)

### Installation

```bash
cd TPs/TP2
pip install -r requirements.txt
```

### Lancement

```bash
python app.py
```

Le script :

1. exécute les **14 tests** au démarrage ;
2. affiche la démo (clé `QZKVM`, texte chiffré, texte déchiffré) ;
3. démarre le serveur sur **http://localhost:5001**.

Si un test échoue, le serveur ne démarre pas : c'est volontaire, pour ne jamais lancer une version fausse.

Le port peut être changé :

```bash
# PowerShell
$env:PORT=8080; python app.py

# Bash
PORT=8080 python app.py
```

> Le TP1 utilisait le port 5000. Le TP2 utilise **5001** pour pouvoir faire tourner les deux applications en même temps.

---

## L'interface

L'application reprend la présentation du TP1 : fond sombre, sections empilées dans des blocs, résultats en police monospace. Elle contient trois sections.

### 1. Vigenère

Chiffrer ou déchiffrer un message avec une clé. Le résultat est affiché tel quel, avec le nombre de lettres traitées et la clé effective.

![Section Vigenère — chiffrement de « ATTAQUE A L AUBE » avec la clé CLE](docs/screenshots/vigenere.png)

### 2. Casseur — longueur connue

On colle un texte chiffré, on saisit la longueur de clé, puis on lance le cassage. L'interface affiche :

- la **clé trouvée** ;
- le **texte déchiffré** ;
- un tableau par colonne : lettre la plus fréquente, décalage, lettre de clé retenue et correction éventuelle par khi².

![Casseur — clé QZKVM retrouvée avec la longueur 5 et détail des colonnes](docs/screenshots/casseur.png)

### 3. Bonus — longueur inconnue

Le casseur essaie les longueurs **L = 2 à 10** (bornes modifiables), calcule un indice de coïncidence et un score de vraisemblance française, puis choisit la plus petite longueur lisible. Un tableau compare toutes les longueurs testées.

![Bonus — longueur 5 et clé QZKVM retrouvées automatiquement, tableau des candidats](docs/screenshots/bonus.png)

Les boutons **« Charger la démo »** remplissent le champ avec le texte de démonstration et lancent le calcul.

---

## Partie A — Vigenère et ses conventions

### Les trois conventions

1. **Tout en majuscules, accents retirés.**

   ```text
   Clé à l'école  →  CLE A L'ECOLE
   ```

2. **Espaces, chiffres et ponctuation : recopiés tels quels.**

   ```text
   LA CLE, 14H  →  EP VAX, 14W      (clé TP)
   ```

3. **La clé n'avance que sur les lettres.**

   Elle saute les espaces, la virgule et les chiffres. Dans l'exemple ci-dessus, les lettres `L A C L E H` consomment les lettres de clé `T P T P T P` ; l'espace, la virgule et `14` sont simplement recopiés.

### Formules

Avec `A = 0, B = 1, …, Z = 25` :

```text
Chiffrement :  C = (M + K) mod 26
Déchiffrement : M = (C − K) mod 26
```

- `M` = rang de la lettre du message ;
- `K` = rang de la lettre de clé ;
- `C` = rang de la lettre chiffrée.

La clé est répétée autant que nécessaire, mais **seulement sur les lettres**.

### Vecteurs de test du sujet

| Message | Clé | Chiffré attendu |
|---|---|---|
| `ATTAQUE A L AUBE` | `CLE` | `CEXCBYG L P CFFG` |
| `Rendez-vous à 14h, porte B` | `LUNE` | `CYAHPT-ISFM N 14L, AIEXP V` |
| `WACH NE9RAW` | `TP` | `PPVW GT9KPP` |
| `La clé est cachée.` | `SECRET` | `DE ECI XKX ERGAWI.` |
| `Bonjour, ça va ?` | `TP` | `UDGYHJK, RT KT ?` |

Ces cinq cas sont testés dans les deux sens (chiffrement et déchiffrement) au démarrage.

### Exemple détaillé

Message : `LA CLE, 14H` — clé : `TP`

| Message | L | A |   | C | L | E | , |   | 1 | 4 | H |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Clé | T | P |   | T | P | T |   |   |   |   | P |
| Chiffré | E | P |   | V | A | X | , |   | 1 | 4 | W |

La clé `TP` se répète sur les lettres uniquement : `L+T=E`, `A+P=P`, `C+T=V`, `L+P=A`, `E+T=X`, `H+P=W`.

---

## Partie B — casser Vigenère

On donne un texte chiffré et la **longueur de la clé** `L`. Le casseur retrouve la clé.

### La méthode, étape par étape

1. **Garder seulement les lettres** du texte chiffré (on ignore espaces, chiffres et ponctuation).
2. **Découper en `L` colonnes** :
   - colonne 1 : lettres 1, 1+L, 1+2L… ;
   - colonne 2 : lettres 2, 2+L, 2+2L… ;
   - etc.
3. **Dans chaque colonne**, trouver la lettre la plus fréquente : c'est un **E chiffré**.
4. **Décalage = cette lettre − E.** Si le résultat est négatif, on ajoute 26.
   - `G − E = 2` → lettre de clé `C` (car `A=0, B=1, C=2`) ;
   - `D − E = −1 + 26 = 25` → lettre de clé `Z`.
5. **Assembler les `L` lettres** : c'est la clé. On vérifie en déchiffrant avec le module de la partie A.

### Pourquoi chaque colonne est un César

Avec une clé de longueur `L`, toutes les lettres d'une même colonne sont décalées par **la même lettre de clé**. Chaque colonne est donc un simple chiffre de César. La lettre la plus fréquente du français étant `E`, la lettre la plus fréquente d'une colonne est en principe `E` chiffré.

### Exemple du sujet

Texte chiffré de démonstration (extrait) :

```text
BZ CZOKQSOQ TDC YADMOZE HDZJEU REM FHNSN BHHXXUFDC ZEIDXOUUKC.
GM SNXAUTDXOUQKSOQ WZBVZJHD LGU ROPXUR VZE FDBNADMON MKSYMUIDON
BUTFZZJ KSMQ B HXAAHLKOUEM. ...
```

Longueur choisie : `L = 5`.

| Colonne | Lettres les plus fréquentes | Calcul | Clé |
|---|---|---|---|
| 1 | `U` 15, `J` 10, `I` 8 | `U − E = 16` | `Q` |
| 2 | `D` 17, `K` 9, `R` 9 | `D − E = −1 + 26 = 25` | `Z` |
| 3 | `O` 14, `S` 9, `X` 9 | `O − E = 10` | `K` |
| 4 | `Z` 14, `N` 12, `D` 9 | `Z − E = 21` | `V` |
| 5 | `E` 13, `Q` 11, `Z` 9 | voir ci-dessous | `M` |

Clé trouvée : **`QZKVM`**.

Texte déchiffré :

```text
LA SECURITE DES DONNEES REPOSE SUR TROIS PRINCIPES ESSENTIELS.
LA CONFIDENTIALITE GARANTIT QUE SEULES LES PERSONNES AUTORISEES
PEUVENT LIRE L INFORMATION. L INTEGRITE ASSURE QUE LES DONNEES
NE SONT PAS MODIFIEES SANS AUTORISATION. ...
```

### La vérification par khi²

La règle « lettre la plus fréquente = E chiffré » est une **heuristique**. Sur une colonne courte, une autre lettre peut dépasser `E` par hasard. Dans l'exemple ci-dessus, la colonne 5 a `E` en tête (13 occurrences) : la méthode directe proposerait `A`.

Pour éviter cette erreur, le code ajoute une **vérification par khi²** :

- pour chaque lettre présente dans la colonne, on la considère comme un candidat « E chiffré » ;
- on décrypte la colonne avec le décalage correspondant ;
- on compare la distribution obtenue aux fréquences du français ;
- on garde le décalage qui donne la distribution la plus française.

La méthode directe reste la règle principale. La correction n'est appliquée que si elle apporte un **gain net** (au moins 25 % sur le khi²). L'interface signale alors la colonne par un badge `corrigée : A → M (khi²)`.

C'est toujours de l'analyse de fréquences, sans bibliothèque externe.

---

## Bonus — longueur de clé inconnue

Le bonus ne demande pas la longueur : il faut la retrouver.

### Méthode

On essaie `L = 2` à `10`. Pour chaque longueur :

1. on découpe le texte en `L` colonnes ;
2. on calcule l'**indice de coïncidence (IC)** moyen des colonnes ;
3. on casse la clé et on calcule un **score de vraisemblance française** (khi²) du texte déchiffré.

En français, l'IC vaut environ **0,074**. Avec un mauvais découpage, les lettres se mélangent et l'IC tombe vers **0,038** (texte uniforme).

On garde la **plus petite longueur** dont l'IC est proche du meilleur et dont le texte déchiffré reste lisible. Les multiples de la vraie longueur donnent aussi un bon IC : choisir la plus petite revient à prendre la **période fondamentale** de la clé.

### Exemple sur la démo

| Longueur | Clé candidate | IC moyen | Score khi² | Verdict |
|---|---|---|---|---|
| 2 | `ZJ` | 0,047 | 1321,2 | faible |
| 3 | `JZZ` | 0,046 | 1619,3 | faible |
| 4 | `KVJJ` | 0,046 | 1058,3 | faible |
| **5** | **`QZKVM`** | **0,084** | **36,1** | **choisie** |
| 6 | `MJJJZB` | 0,045 | 1046,8 | faible |
| 7 | `WZVJZXZ` | 0,048 | 753,0 | faible |
| 8 | `ZJXKZKIK` | 0,045 | 887,9 | faible |
| 9 | `XZMMGJNVC` | 0,045 | 767,6 | faible |
| 10 | `QZKVMQZKVM` | 0,083 | 36,1 | IC élevé (multiple) |

La longueur 5 est choisie : c'est la plus petite qui donne un texte lisible.

---

## Challenge 1 et Challenge 2

Les textes et les clés des challenges sont fournis sur la plateforme, un par binôme. L'application est générique : elle traite n'importe quel texte.

### Challenge 1 — Vigenère

1. Ouvrir la section **Vigenère**.
2. Coller le message chiffré dans le champ du haut.
3. Saisir la clé donnée.
4. Cliquer sur **Déchiffrer**.

Le texte déchiffré contient le **flag**.

### Challenge 2 — Casseur

1. Ouvrir la section **Casseur**.
2. Coller le texte chiffré.
3. Choisir la longueur de clé indiquée par le sujet, puis cliquer sur **Casser le chiffrement**.
4. Si la longueur n'est pas donnée, utiliser la section **Bonus** : elle retrouve la longueur et la clé.
5. Contrôler le résultat en recopiant le texte et la clé dans la section **Vigenère**, puis en cliquant sur **Déchiffrer**.

La **clé retrouvée est le flag** (à mettre au format demandé par la plateforme si nécessaire).

---

## Tests et ligne de commande

### Tests automatiques

```bash
python vigenere.py --tests
```

Affiche les 14 vérifications :

- les 5 vecteurs du sujet, en chiffrement et en déchiffrement ;
- la normalisation `Clé à l'école` → `CLE A L'ECOLE` ;
- la clé qui saute espaces, virgule et chiffres ;
- le casseur avec longueur connue ;
- le bonus avec longueur inconnue.

### Ligne de commande

Le module peut aussi être utilisé sans l'interface :

```bash
# Chiffrer
python vigenere.py --encrypt "ATTAQUE A L AUBE" --key CLE

# Déchiffrer
python vigenere.py --decrypt "CEXCBYG L P CFFG" --key CLE

# Casser avec une longueur connue
python vigenere.py --break "TEXTE CHIFFRE" --length 5

# Casser avec une longueur inconnue
python vigenere.py --auto "TEXTE CHIFFRE"

# Afficher la démo
python vigenere.py --demo
```

---

## Structure du projet

```text
TP2/
├── app.py                  # Serveur Flask, interface (style TP1) et routes API
├── vigenere.py             # Cœur : normalisation, Vigenère, casseur, bonus, tests, CLI
├── requirements.txt        # Flask
├── docs/
│   └── screenshots/        # Captures d'écran de l'interface (README)
│       ├── vigenere.png
│       ├── casseur.png
│       └── bonus.png
└── README.md               # Ce fichier
```

### Rôles des fichiers

- **`vigenere.py`** : aucune dépendance à Flask. Contient `normalize`, `vigenere_encrypt`, `vigenere_decrypt`, `build_trace`, `split_columns`, `recover_key`, `break_vigenere`, `break_unknown_length`, `test_results`.
- **`app.py`** : contient l'interface (HTML/CSS/JS inline, même style que le TP1) et expose le cœur via `/api/vigenere`, `/api/break`, `/api/break-auto` et `/api/demo`.

---

## Notes

- **Aucune bibliothèque de cryptographie** : les décalages, la normalisation, les fréquences et le khi² sont codés à la main.
- Le casseur fonctionne sur **n'importe quel texte français assez long**, pas seulement sur la démo.
- Les accents sont retirés, mais la ponctuation est conservée : les apostrophes, virgules, points et chiffres restent en place.
- La démo utilise la clé **`QZKVM`** et un texte d'exemple dont le début reprend celui du sujet.
