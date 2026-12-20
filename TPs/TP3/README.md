# CryptoBox — TP 3 · Brique 3

Ce TP continue **CryptoBox**, l'outil commencé aux séances précédentes. Il ajoute deux modules :

- **Partie A** — un **RSA jouet** entièrement codé à la main ;
- **Partie B** — des **empreintes SHA-256** (texte, fichier, comparaison de fichiers) ;
- **Bonus** — la recherche d'un **mot de passe de 4 lettres** à partir de son empreinte SHA-256.

Le projet reprend les conventions de TP1/TP2 : Python, interface web Flask, tests automatiques au démarrage, mêmes couleurs et même organisation.

> **Challenge** : le sujet de la plateforme fournit les valeurs propres à votre binôme (clé privée, clé publique, message chiffré, empreinte de mot de passe). L'outil est générique : il suffit de saisir ces valeurs dans l'interface ou en ligne de commande. Aucune valeur de challenge n'est codée en dur dans ce dépôt.

---

## Sommaire

1. [Aperçu de l'interface](#aperçu-de-linterface)
2. [Installation et lancement](#installation-et-lancement)
3. [Structure du projet](#structure-du-projet)
4. [Partie A — RSA jouet](#partie-a--rsa-jouet)
5. [Partie B — empreintes SHA-256](#partie-b--empreintes-sha-256)
6. [Bonus — mot de passe de 4 lettres](#bonus--mot-de-passe-de-4-lettres)
7. [Résoudre les challenges](#résoudre-les-challenges)
8. [Tests automatiques](#tests-automatiques)
9. [Ligne de commande](#ligne-de-commande)
10. [Captures d'écran](#captures-décran)

---

## Aperçu de l'interface

L'interface contient sept panneaux :

1. fabrication des clés RSA ;
2. chiffrement d'un mot et déchiffrement d'une suite de nombres ;
3. cassage d'une clé publique RSA ;
4. empreinte SHA-256 d'un texte ;
5. empreinte SHA-256 d'un fichier ;
6. comparaison de deux fichiers ;
7. bonus « mot de passe de 4 lettres ».

Chaque panneau est indépendant et utilise l'API Flask correspondante.

[Voir la capture complète de l'interface](screenshots/00-interface-complete.png)

---

## Installation et lancement

### Prérequis

- **Python 3.10+**
- **Flask** (seule dépendance)

### Installation

```bash
cd TPs/TP3
pip install -r requirements.txt
```

### Lancement de l'interface

```bash
python app.py
```

Le script :

1. exécute les tests RSA et SHA-256 ;
2. affiche quelques exemples dans le terminal ;
3. démarre le serveur sur **http://localhost:5002**.

Si un test échoue, le serveur ne démarre pas : c'est volontaire, pour ne jamais lancer une version fausse.

Ouvrez ensuite :

```text
http://localhost:5002
```

Le port peut être changé :

```powershell
# PowerShell
$env:PORT=8080; python app.py
```

```bash
# Bash
PORT=8080 python app.py
```

> TP1 utilise le port 5000, TP2 le port 5001, TP3 le port **5002** : les trois applications peuvent tourner en même temps.

### Lancement sans interface

Les modules fonctionnent aussi seuls :

```bash
python rsa.py --tests
python sha256tool.py --tests

python rsa.py --keys --p 5 --q 11 --e 3
python rsa.py --encrypt-word BSD --n 55 --e 3
python rsa.py --decrypt-word "1 2 27" --n 55 --d 27

python sha256tool.py --text abc
python sha256tool.py --file README.md
```

---

## Structure du projet

```text
TP3/
├── app.py                       # Serveur Flask, interface et routes API
├── rsa.py                       # RSA jouet : clés, puissance_mod, chiffrement, cassage
├── sha256tool.py                # SHA-256 : texte, fichier, comparaison, bonus
├── requirements.txt             # Flask
├── README.md                    # Ce fichier
└── screenshots/
    ├── 00-interface-complete.png
    ├── 01-rsa-cles.png
    ├── 02-rsa-chiffrement.png
    ├── 03-rsa-cassage.png
    ├── 04-sha-texte.png
    ├── 05-sha-fichier.png
    ├── 06-sha-comparaison.png
    └── 07-bonus.png
```

Rôles des fichiers :

- **`rsa.py`** : aucune dépendance à Flask. Contient `gcd`, `is_valid_e`, `find_d`, `puissance_mod`, `build_keys`, `chiffrer_mot`, `dechiffrer_nombres`, `factor_n`, `break_rsa`, les tests et la ligne de commande.
- **`sha256tool.py`** : aucune dépendance à Flask. Contient `sha256_text`, `sha256_file`, `sha256_stream`, `compare_files`, `brute_force_password`, les tests et la ligne de commande.
- **`app.py`** : interface HTML/CSS/JS inline, routes `/api/rsa/*`, `/api/sha/*` et `/api/brute`.

---

## Partie A — RSA jouet

### Fonctionnement général

À partir de deux nombres `p` et `q` et d'un exposant public `e` :

```text
n   = p × q
φ   = (p − 1) × (q − 1)
d   = le plus petit entier ≥ 1 tel que (e × d) mod φ = 1
```

- **Clé publique** : `(n, e)`
- **Clé privée** : `(n, d)`
- **Chiffrement d'un nombre** : `c = m^e mod n`
- **Déchiffrement d'un nombre** : `m = c^d mod n`

Aucune bibliothèque RSA et aucune fonction de puissance modulaire toute faite ne sont utilisées. Tout est codé à la main dans `rsa.py`.

---

### 1. Fabrication des clés — `build_keys`

**Code :**

```python
def build_keys(p: int, q: int, e: int) -> dict:
    if p <= 1 or q <= 1:
        raise ValueError("p et q doivent être des entiers supérieurs à 1.")

    n = p * q
    phi = (p - 1) * (q - 1)

    if n <= MAX_LETTER:
        raise ValueError("n doit être strictement supérieur à 25.")

    if not is_valid_e(e, phi):
        raise ValueError("e et phi ne sont pas premiers entre eux.")

    d = find_d(e, phi)
    return {"p": p, "q": q, "n": n, "phi": phi, "e": e, "d": d}
```

**Fonctionnement :**

1. calcule `n = p × q` ;
2. calcule `φ = (p − 1)(q − 1)` ;
3. vérifie que `n > 25`, indispensable pour chiffrer des lettres ;
4. vérifie que `e` est valide ;
5. cherche `d` ;
6. renvoie les deux clés.

![Fabrication des clés RSA](screenshots/01-rsa-cles.png)

---

### 2. Vérification de `e` — `is_valid_e`

Le sujet impose : **aucun nombre de 2 à e ne doit diviser à la fois e et φ**.

C'est la condition « `e` et `φ` sont premiers entre eux ». Elle est vérifiée sans `math.gcd` :

```python
def is_valid_e(e: int, phi: int) -> bool:
    if e < 2:
        return False
    for k in range(2, e + 1):
        if e % k == 0 and phi % k == 0:
            return False
    return True
```

**Fonctionnement :** on essaie tous les diviseurs `k` de `2` à `e`. Si un même `k` divise `e` et `φ`, la clé est refusée.

Exemples :

| e | φ | Valide ? | Pourquoi |
|---|---|---|---|
| 3 | 40 | oui | aucun diviseur commun |
| 5 | 40 | non | 5 divise `e` et `φ` |
| 10 | 40 | non | 10 divise `e` et `φ` |

---

### 3. Recherche de `d` — `find_d`

**Code :**

```python
def find_d(e: int, phi: int) -> int:
    d = 1
    while (e * d) % phi != 1:
        d += 1
        if d > phi:
            raise ValueError("e n'est pas inversible modulo phi.")
    return d
```

**Fonctionnement :** on essaie exactement `d = 1, 2, 3…` jusqu'à ce que `(e × d) mod φ = 1`. La borne `d > phi` évite une boucle infinie si `e` et `φ` ne sont pas premiers entre eux.

Exemple : `e = 3`, `φ = 40` → `d = 27`, car `3 × 27 = 81` et `81 mod 40 = 1`.

---

### 4. Puissance modulaire — `puissance_mod`

Aucune fonction `pow(m, e, n)` ni exponentiation rapide n'est utilisée. La méthode est celle du sujet :

```python
def puissance_mod(m: int, exponent: int, n: int) -> int:
    r = 1
    m %= n
    for _ in range(exponent):
        r = (r * m) % n
    return r
```

**Fonctionnement :**

1. on part de `r = 1` ;
2. on répète `exponent` fois `r = (r × m) mod n` ;
3. on renvoie `r`.

Le modulo est appliqué à chaque multiplication pour garder des nombres raisonnables.

---

### 5. Chiffrement et déchiffrement des lettres

**Conventions :**

- `A = 0, B = 1, …, Z = 25`
- chaque lettre est chiffrée **seule** : un mot de 8 lettres donne 8 nombres ;
- il faut `n > 25` ;
- les espaces, chiffres et accents sont retirés avant le chiffrement des mots.

**Code du chiffrement :**

```python
def chiffrer_mot(word: str, n: int, e: int) -> list[int]:
    if n <= MAX_LETTER:
        raise ValueError("n doit être strictement supérieur à 25.")

    word = clean_word(word)
    if not word:
        raise ValueError("Le mot doit contenir au moins une lettre A-Z.")

    return [
        chiffrer_nombre(letter_to_number(ch), e, n)
        for ch in word
    ]
```

**Code du déchiffrement :**

```python
def dechiffrer_nombres(numbers: list[int], n: int, d: int) -> str:
    letters = []
    for value in numbers:
        m = dechiffrer_nombre(value, d, n)
        if m > MAX_LETTER:
            raise ValueError("Le nombre déchiffré n'est pas une lettre.")
        letters.append(number_to_letter(m))
    return "".join(letters)
```

**Fonctionnement :**

- `chiffrer_mot` convertit chaque lettre en son rang (`A → 0`, `B → 1`, …), applique `c = m^e mod n`, puis renvoie la liste des nombres ;
- `dechiffrer_nombres` applique `m = c^d mod n`, vérifie que le résultat est bien entre 0 et 25, puis reconvertit en lettre.

Exemple : `BSD` → `B = 1`, `S = 18`, `D = 3` → trois nombres chiffrés séparément.

![Chiffrement et déchiffrement RSA](screenshots/02-rsa-chiffrement.png)

---

### 6. Exemples du sujet vérifiés

| Exemple | Résultat |
|---|---|
| `p = 5, q = 11, e = 3` | `n = 55`, `φ = 40`, `d = 27` |
| Chiffrer `9` | `14` |
| Déchiffrer `14` | `9` |
| Chiffrer `BSD` | `1 2 27` |
| `p = 61, q = 53, e = 17` | `n = 3233`, `d = 2753` |
| Chiffrer `65` | `2790` |

Ces exemples sont testés automatiquement par `python rsa.py --tests`.

---

### 7. Casser une clé publique — `factor_n` et `break_rsa`

**Code de la factorisation :**

```python
def factor_n(n: int) -> tuple[int, int]:
    p = 2
    while p * p <= n:
        if n % p == 0:
            return p, n // p
        p += 1
    raise ValueError("n est premier : impossible de le factoriser.")
```

**Code du cassage :**

```python
def break_rsa(n: int, e: int, numbers: list[int]) -> dict:
    p, q = factor_n(n)
    phi = (p - 1) * (q - 1)

    if not is_valid_e(e, phi):
        raise ValueError("e est invalide pour ce phi.")

    d = find_d(e, phi)
    word = dechiffrer_nombres(numbers, n, d)

    return {"p": p, "q": q, "n": n, "phi": phi, "e": e, "d": d, "word": word}
```

**Fonctionnement :**

1. `factor_n` essaie les diviseurs `2, 3, 4…` jusqu'à `p² > n` ;
2. on calcule `φ = (p − 1)(q − 1)` ;
3. on retrouve `d` avec `find_d` ;
4. on déchiffre le message avec `dechiffrer_nombres`.

> Les facteurs sont renvoyés dans l'ordre croissant (`p ≤ q`). Si votre sujet donne `p = 61, q = 53`, l'outil peut afficher `p = 53, q = 61` : c'est le même couple de facteurs.

![Cassage d'une clé publique RSA](screenshots/03-rsa-cassage.png)

---

### 8. Pourquoi RSA est-il sûr ?

La sécurité de RSA repose sur une **asymétrie de difficulté** entre deux opérations :

| Opération | Qui la fait | Difficulté |
|---|---|---|
| Multiplier deux grands nombres premiers `p × q` | Tout le monde (fabrication des clés) | Facile, quasi instantané |
| Retrouver `p` et `q` à partir de `n` | Un attaquant qui ne connaît que la clé publique `(n, e)` | **Très difficile** pour de grands `n` |

- La clé publique `(n, e)` peut être donnée à tout le monde.
- Pour retrouver la clé privée `d`, il faut calculer `φ = (p − 1)(q − 1)`, donc **connaître `p` et `q`**.
- Or, sans `p` ni `q`, il faut **factoriser `n`**. Aucun algorithme connu ne sait factoriser un nombre de 2048 bits (environ 600 chiffres décimaux) en un temps raisonnable, même avec les ordinateurs actuels. C'est le **problème de la factorisation**.
- À l'inverse, si `p` et `q` sont connus, calculer `n`, `φ` et `d` est immédiat. C'est ce que fait `break_rsa` : il factorise `n` par essais successifs, ce qui est **instantané pour `n = 3233`** (RSA jouet) mais **irréalisable pour un vrai `n`**.

En résumé : RSA est sûr **tant que `n` est assez grand et que la factorisation reste difficile**. Dans ce TP, les clés sont volontairement minuscules (`n = 55`, `3233`) pour pouvoir être cassées à la main : ce sont des **RSA jouets**, pédagogiques, et **jamais** utilisables pour protéger de vraies données.

---

## Partie B — empreintes SHA-256

Cette partie utilise **`hashlib`**, la bibliothèque standard de Python, comme autorisé par le sujet.

### 1. Empreinte d'un texte — `sha256_text`

**Code :**

```python
def sha256_text(text: str) -> str:
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()
```

**Fonctionnement :** le texte est encodé en UTF-8, haché par SHA-256, puis converti en chaîne hexadécimale de 64 caractères.

Exemples testés :

| Entrée | Empreinte SHA-256 |
|---|---|
| `abc` | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| texte vide | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `BSD` | `49d9777da612e1f4e9269fa9f93ea324a66f9dcc7722ad812de124ef3f266d93` |

![Empreinte SHA-256 d'un texte](screenshots/04-sha-texte.png)

---

### 2. Empreinte d'un fichier — `sha256_file`

**Code :**

```python
def sha256_stream(stream, chunk_size: int = 64 * 1024) -> str:
    digest = hashlib.sha256()
    while True:
        block = stream.read(chunk_size)
        if not block:
            break
        digest.update(block)
    return digest.hexdigest()


def sha256_file(path: str | Path) -> str:
    with open(path, "rb") as handle:
        return sha256_stream(handle)
```

**Fonctionnement :** le fichier est ouvert en binaire et lu par blocs de 64 Kio. On met à jour le même objet `hashlib.sha256` à chaque bloc. Cela permet de hacher un fichier volumineux sans le charger entièrement en mémoire.

Dans l'interface, on choisit un fichier et on obtient directement son empreinte.

![Empreinte SHA-256 d'un fichier](screenshots/05-sha-fichier.png)

---

### 3. Comparer deux fichiers — `compare_files`

**Code :**

```python
def compare_files(path1, path2) -> dict:
    hash1 = sha256_file(path1)
    hash2 = sha256_file(path2)
    return {
        "file1": str(path1),
        "file2": str(path2),
        "hash1": hash1,
        "hash2": hash2,
        "identical": hash1 == hash2,
    }
```

**Fonctionnement :** on calcule l'empreinte des deux fichiers, puis on compare les deux chaînes.

- empreintes identiques → **fichiers identiques** ;
- empreintes différentes → **fichier modifié**.

L'interface affiche le verdict et les deux empreintes.

![Comparaison SHA-256 de deux fichiers](screenshots/06-sha-comparaison.png)

---

### 4. Sens unique et effet avalanche

**Sens unique (one-way) :**

SHA-256 est une fonction de hachage **à sens unique** : il est facile de calculer l'empreinte d'un message, mais **impossible en pratique** de retrouver le message à partir de son empreinte.

- **Calculer `SHA-256(message)`** : instantané, quelle que soit la taille du message.
- **Retrouver le message depuis l'empreinte** : il faudrait essayer tous les messages possibles, soit `2²⁵⁶` possibilités (environ `10⁷⁷`). Même avec tous les ordinateurs du monde, cela prendrait un temps démesuré.
- C'est pour cela que le **bonus** fonctionne : on ne « déchiffre » pas l'empreinte, on essaie les 456 976 combinaisons de 4 lettres jusqu'à trouver celle qui redonne la même empreinte. Avec un vrai mot de passe long, cette recherche deviendrait irréalisable.
- Une empreinte SHA-256 a **256 bits** (64 caractères hexadécimaux). Deux messages différents ont une probabilité infime de produire la même empreinte (collision) : c'est ce qui permet de comparer des fichiers de façon fiable.

**Effet avalanche :**

L'**effet avalanche** signifie qu'une **toute petite modification** du message d'entrée change **complètement** l'empreinte de sortie, en moyenne **la moitié des bits** (environ 128 bits sur 256).

Exemple : ajouter ou changer un seul caractère suffit à bouleverser toute l'empreinte.

| Entrée | Empreinte SHA-256 |
|---|---|
| `abc` | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| `abd` | `a52d159f262b2c6ddb724a61840befc36eb30c88877a4030b65cbe86298449c9` |

Conséquence pratique : on ne peut pas deviner une empreinte « proche » à partir d'une autre, ni repérer où le message a été modifié. C'est pourquoi SHA-256 est utilisé pour **vérifier l'intégrité** d'un fichier : la moindre modification, même d'un seul octet, produit une empreinte différente et la comparaison échoue.

---

## Bonus — mot de passe de 4 lettres

**Code :**

```python
def brute_force_password(target_hash: str, length: int = 4) -> dict:
    target = target_hash.strip().lower()
    start = time.perf_counter()
    attempts = 0

    for combo in itertools.product(ALPHABET, repeat=length):
        candidate = "".join(combo)
        attempts += 1
        digest = hashlib.sha256(candidate.encode("ascii")).hexdigest()
        if digest == target:
            return {
                "password": candidate,
                "attempts": attempts,
                "seconds": time.perf_counter() - start,
            }

    return {"password": None, "attempts": attempts, ...}
```

**Fonctionnement :**

1. on vérifie que l'empreinte fait bien 64 caractères hexadécimaux ;
2. on génère toutes les combinaisons `AAAA, AAAB, AAAC, …, ZZZZ` avec `itertools.product` ;
3. pour chaque candidat, on calcule son empreinte SHA-256 ;
4. dès que l'empreinte correspond, on renvoie le mot de passe, le nombre d'essais et la durée.

- alphabet : 26 lettres majuscules ;
- longueur par défaut : 4 (26⁴ = **456 976** candidats) ;
- l'interface indique le mot trouvé, le nombre d'essais et la durée.

![Bonus : mot de passe de 4 lettres](screenshots/07-bonus.png)

---

## Résoudre les challenges

Les trois challenges sont indépendants. Utilisez les valeurs fournies par votre sujet.

### 1. Flag RSA — clé privée connue

On vous donne `(n, d)` et une suite de nombres chiffrés.

**Avec l'interface** : section « RSA — chiffrer / déchiffrer », partie « Déchiffrer des nombres ». Saisir `n`, `d`, coller les nombres, cliquer sur **Déchiffrer les nombres**.

**En ligne de commande** :

```bash
python rsa.py --decrypt-word "NOMBRE1 NOMBRE2 NOMBRE3" --n N --d D
```

Le mot affiché est le flag.

### 2. Flag casse RSA — clé publique seulement

On vous donne `(n, e)` et une suite de nombres chiffrés.

**Avec l'interface** : section « RSA — casser une clé publique ». Saisir `n`, `e`, coller les nombres, cliquer sur **Factoriser et déchiffrer**.

**En ligne de commande** :

```bash
python rsa.py --break --n N --e E --cipher "NOMBRE1 NOMBRE2 NOMBRE3"
```

L'outil affiche `p`, `q`, `φ`, `d` et le mot déchiffré.

### 3. Bonus — mot de passe de 4 lettres

On vous donne une empreinte SHA-256.

**Avec l'interface** : section « Bonus — retrouver un mot de passe de 4 lettres ». Coller l'empreinte et cliquer sur **Retrouver le mot de passe**.

**En ligne de commande** :

```bash
python sha256tool.py --password EMPREINTE_SHA256
```

Le mot de passe trouvé est le flag.

---

## Tests automatiques

### RSA

```bash
python rsa.py --tests
```

Vérifie :

- `p=5, q=11, e=3` → `n=55`, `φ=40`, `d=27` ;
- `9` → `14` → `9` ;
- `BSD` → `1 2 27` → `BSD` ;
- la validité de `e` ;
- `p=61, q=53, e=17` → `n=3233`, `d=2753` ;
- `65` → `2790` ;
- le cassage de `n=3233` et le déchiffrement d'un message.

### SHA-256

```bash
python sha256tool.py --tests
```

Vérifie :

- `abc`, le texte vide et `BSD` ;
- l'empreinte d'un fichier ;
- la comparaison de deux fichiers identiques puis modifiés ;
- le bonus avec l'empreinte de `CODE`.

### Tout lancer

```bash
python app.py
```

Les deux séries de tests sont exécutées avant le démarrage du serveur.

---

## Ligne de commande

### RSA (`rsa.py`)

```bash
# Tests
python rsa.py --tests

# Fabriquer les clés
python rsa.py --keys --p 5 --q 11 --e 3

# Chiffrer un mot lettre par lettre
python rsa.py --encrypt-word BSD --n 55 --e 3

# Déchiffrer une suite de nombres
python rsa.py --decrypt-word "1 2 27" --n 55 --d 27

# Chiffrer / déchiffrer un nombre isolé
python rsa.py --encrypt-number 65 --n 3233 --e 17
python rsa.py --decrypt-number 2790 --n 3233 --d 2753

# Casser une clé publique (exemple : BSD chiffré avec n=3233, e=17)
python rsa.py --break --n 3233 --e 17 --cipher "1 2100 1211"
```

### SHA-256 (`sha256tool.py`)

```bash
# Tests
python sha256tool.py --tests

# Empreinte d'un texte
python sha256tool.py --text abc

# Empreinte d'un fichier
python sha256tool.py --file README.md

# Comparer deux fichiers
python sha256tool.py --compare fichier1.txt fichier2.txt

# Bonus : retrouver un mot de passe de 4 lettres
python sha256tool.py --password EMPREINTE_SHA256
```

### Gestion des erreurs en CLI

Les deux scripts attrapent les erreurs usuelles et affichent un message clair sur la sortie d'erreur, avec un code de retour `1` (au lieu d'une trace Python) :

- **fichier absent** (`--file`, `--compare`) : `Erreur : fichier introuvable : …` ;
- **`e` invalide** (`--keys`, `--encrypt-word`, `--encrypt-number`, `--break`) : `Erreur : e = … est invalide : e et phi = … ne sont pas premiers entre eux.` ;
- **saisie invalide** : nombres non entiers, `n` trop petit, empreinte SHA-256 mal formée, longueur invalide, etc.

```bash
python rsa.py --keys --p 5 --q 11 --e 5
# Erreur : e = 5 est invalide : e et phi = 40 ne sont pas premiers entre eux.

python sha256tool.py --file inexistant.txt
# Erreur : fichier introuvable : inexistant.txt
```

---

## Captures d'écran

Toutes les captures ont été prises sur l'interface réelle, avec les exemples du sujet.

| Capture | Contenu |
|---|---|
| [Interface complète](screenshots/00-interface-complete.png) | Vue de toute la page |
| [Clés RSA](screenshots/01-rsa-cles.png) | `p=5, q=11, e=3` → `n=55`, `φ=40`, `d=27` |
| [Chiffrement RSA](screenshots/02-rsa-chiffrement.png) | `BSD` → `1 2 27` → `BSD` |
| [Cassage RSA](screenshots/03-rsa-cassage.png) | `n=3233`, `e=17` → `p=53`, `q=61`, `d=2753` |
| [SHA-256 texte](screenshots/04-sha-texte.png) | `abc` → `ba7816…15ad` |
| [SHA-256 fichier](screenshots/05-sha-fichier.png) | Empreinte du fichier `tp3_demo_a.txt` |
| [Comparaison SHA-256](screenshots/06-sha-comparaison.png) | `tp3_demo_a.txt` vs `tp3_demo_b.txt` |
| [Bonus](screenshots/07-bonus.png) | Empreinte de `CODE` → `CODE` |

---

## Notes

- **Aucune bibliothèque RSA** et **aucune fonction de puissance modulaire toute faite** : `gcd`, `is_valid_e`, `find_d`, `puissance_mod`, `factor_n` sont codés à la main.
- `hashlib` est utilisé uniquement pour la partie B, comme demandé par le sujet.
- L'interface est volontairement générique : elle traite les valeurs de n'importe quel binôme.
- Les tests du sujet sont exécutés au démarrage : si une régression est introduite, le serveur refuse de démarrer.
