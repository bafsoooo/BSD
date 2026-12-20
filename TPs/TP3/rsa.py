"""
CryptoBox — TP 3, Brique 3 · Partie A
=====================================
RSA jouet, entièrement codé à la main.

Conventions :
    A = 0, B = 1, …, Z = 25
    chaque lettre est chiffrée séparément (un mot de 8 lettres → 8 nombres)
    n doit être strictement supérieur à 25

Aucune bibliothèque RSA et aucune fonction de puissance modulaire toute
faite : l'exponentiation est une simple boucle de multiplications.

Usage :
    python rsa.py --tests
    python rsa.py --keys --p 5 --q 11 --e 3
    python rsa.py --encrypt-word BSD --n 55 --e 3
    python rsa.py --decrypt-word "1 2 27" --n 55 --d 27
    python rsa.py --break --n 3233 --e 17 --cipher "1 2100 1211"
"""

from __future__ import annotations

import argparse
import string
import sys

ALPHABET = string.ascii_uppercase
MAX_LETTER = len(ALPHABET) - 1  # Z = 25


# ──────────────────────────────────────────────
# 1. Outils arithmétiques codés à la main
# ──────────────────────────────────────────────

def gcd(a: int, b: int) -> int:
    """PGCD par l'algorithme d'Euclide (sans math.gcd)."""
    a, b = abs(a), abs(b)
    while b:
        a, b = b, a % b
    return a


def is_valid_e(e: int, phi: int) -> bool:
    """
    Vérifie la condition du sujet : aucun entier de 2 à e ne doit
    diviser à la fois e et phi.

    C'est équivalent à gcd(e, phi) == 1, mais la vérification est
    écrite exactement comme demandé.
    """
    if e < 2:
        return False
    for k in range(2, e + 1):
        if e % k == 0 and phi % k == 0:
            return False
    return True


def find_d(e: int, phi: int) -> int:
    """
    Cherche d = 1, 2, 3… jusqu'à ce que (e × d) mod phi = 1.

    On s'arrête au-delà de phi : si aucune solution n'a été trouvée,
    e n'est pas inversible modulo phi.
    """
    if phi <= 0:
        raise ValueError("phi doit être strictement positif.")
    d = 1
    while (e * d) % phi != 1:
        d += 1
        if d > phi:
            raise ValueError(
                f"e={e} n'est pas inversible modulo phi={phi} "
                "(e et phi ne sont pas premiers entre eux)."
            )
    return d


def puissance_mod(m: int, exponent: int, n: int) -> int:
    """
    Calcule m^exponent mod n SANS pow() ni exponentiation rapide.

    Méthode du sujet :
        r = 1
        répéter `exponent` fois : r = (r × m) mod n
    """
    if n <= 0:
        raise ValueError("Le module n doit être strictement positif.")
    if exponent < 0:
        raise ValueError("L'exposant doit être positif ou nul.")

    r = 1
    m %= n
    for _ in range(exponent):
        r = (r * m) % n
    return r


# ──────────────────────────────────────────────
# 2. Fabrication des clés
# ──────────────────────────────────────────────

def build_keys(p: int, q: int, e: int) -> dict:
    """
    Construit la clé publique (n, e) et la clé privée (n, d).

    Retourne un dictionnaire contenant p, q, n, phi, e et d.
    """
    if p <= 1 or q <= 1:
        raise ValueError("p et q doivent être des entiers supérieurs à 1.")

    n = p * q
    phi = (p - 1) * (q - 1)

    if n <= MAX_LETTER:
        raise ValueError(
            f"n = {n} est trop petit : il doit être strictement supérieur à 25 "
            "pour chiffrer des lettres."
        )
    if not is_valid_e(e, phi):
        raise ValueError(
            f"e = {e} est invalide : e et phi = {phi} ne sont pas premiers "
            "entre eux."
        )

    d = find_d(e, phi)
    return {"p": p, "q": q, "n": n, "phi": phi, "e": e, "d": d}


# ──────────────────────────────────────────────
# 3. Conventions lettres / nombres
# ──────────────────────────────────────────────

def clean_word(word: str) -> str:
    """Met en majuscules et ne garde que les lettres A–Z."""
    return "".join(ch for ch in str(word).upper() if ch in ALPHABET)


def letter_to_number(ch: str) -> int:
    """A → 0, B → 1, …, Z → 25."""
    ch = str(ch).upper()
    if ch not in ALPHABET:
        raise ValueError(f"« {ch} » n'est pas une lettre A–Z.")
    return ALPHABET.index(ch)


def number_to_letter(value: int) -> str:
    """0 → A, 1 → B, …, 25 → Z."""
    if not 0 <= value <= MAX_LETTER:
        raise ValueError(
            f"Le nombre {value} ne correspond pas à une lettre (0–25)."
        )
    return ALPHABET[value]


def parse_numbers(text: str | list[int]) -> list[int]:
    """
    Transforme « 1 2 27 », « 1, 2, 27 » ou [1, 2, 27] en liste d'entiers.
    """
    if isinstance(text, list):
        return [int(value) for value in text]

    cleaned = (
        str(text)
        .replace(",", " ")
        .replace(";", " ")
        .replace("[", " ")
        .replace("]", " ")
        .replace("(", " ")
        .replace(")", " ")
    )
    parts = cleaned.split()
    if not parts:
        raise ValueError("Aucun nombre fourni.")
    try:
        return [int(part) for part in parts]
    except ValueError as exc:
        raise ValueError(
            "Le message chiffré doit être une suite de nombres entiers."
        ) from exc


def format_numbers(numbers: list[int]) -> str:
    """Affiche une suite de nombres séparés par des espaces."""
    return " ".join(str(number) for number in numbers)


# ──────────────────────────────────────────────
# 4. Chiffrement / déchiffrement
# ──────────────────────────────────────────────

def chiffrer_nombre(m: int, e: int, n: int) -> int:
    """Chiffre un nombre : c = m^e mod n."""
    return puissance_mod(m, e, n)


def dechiffrer_nombre(c: int, d: int, n: int) -> int:
    """Déchiffre un nombre : m = c^d mod n."""
    return puissance_mod(c, d, n)


def chiffrer_mot(word: str, n: int, e: int) -> list[int]:
    """
    Chiffre un mot lettre par lettre.

    A = 0, B = 1, …, Z = 25 : chaque lettre est convertie en nombre,
    puis chiffrée séparément.
    """
    if n <= MAX_LETTER:
        raise ValueError(
            f"n = {n} est trop petit : il doit être strictement supérieur à 25."
        )

    word = clean_word(word)
    if not word:
        raise ValueError("Le mot doit contenir au moins une lettre A–Z.")

    return [
        chiffrer_nombre(letter_to_number(ch), e, n)
        for ch in word
    ]


def dechiffrer_nombres(numbers: list[int], n: int, d: int) -> str:
    """
    Déchiffre une suite de nombres et reconstruit le mot.

    Chaque nombre déchiffré doit retomber entre 0 et 25.
    """
    if n <= MAX_LETTER:
        raise ValueError(
            f"n = {n} est trop petit : il doit être strictement supérieur à 25."
        )

    numbers = [int(number) for number in numbers]
    if not numbers:
        raise ValueError("Le message chiffré est vide.")

    letters: list[str] = []
    for value in numbers:
        m = dechiffrer_nombre(value, d, n)
        if m > MAX_LETTER:
            raise ValueError(
                f"Le nombre {value} donne {m} après déchiffrement : ce n'est "
                "pas une lettre (mauvaise clé privée ou n trop petit)."
            )
        letters.append(number_to_letter(m))
    return "".join(letters)


# ──────────────────────────────────────────────
# 5. Casser RSA : retrouver p et q
# ──────────────────────────────────────────────

def factor_n(n: int) -> tuple[int, int]:
    """
    Trouve deux facteurs p et q de n en essayant 2, 3, 4…

    On s'arrête quand p² > n : si aucun diviseur n'a été trouvé, n est
    premier et ne peut pas être cassé ainsi.
    """
    if n < 4:
        raise ValueError("n doit être un entier composé supérieur ou égal à 4.")

    p = 2
    while p * p <= n:
        if n % p == 0:
            return p, n // p
        p += 1

    raise ValueError(
        f"n = {n} est premier : impossible de le factoriser en deux "
        "facteurs supérieurs à 1."
    )


def break_rsa(n: int, e: int, numbers: list[int]) -> dict:
    """
    Casse une clé publique (n, e) :
      1. factorise n en p × q ;
      2. calcule phi = (p − 1)(q − 1) ;
      3. retrouve d ;
      4. déchiffre le message.
    """
    p, q = factor_n(n)
    phi = (p - 1) * (q - 1)

    if not is_valid_e(e, phi):
        raise ValueError(
            f"e = {e} est invalide pour phi = {phi}."
        )

    d = find_d(e, phi)
    word = dechiffrer_nombres(numbers, n, d)

    return {
        "p": p,
        "q": q,
        "n": n,
        "phi": phi,
        "e": e,
        "d": d,
        "word": word,
    }


# ──────────────────────────────────────────────
# 6. Tests
# ──────────────────────────────────────────────

def test_results() -> list[dict]:
    """Vérifie tous les exemples du sujet."""
    results: list[dict] = []

    def check(name: str, got, expected) -> None:
        results.append({
            "name": name,
            "got": got,
            "expected": expected,
            "ok": got == expected,
        })

    # Exemple 1 : p = 5, q = 11, e = 3
    keys = build_keys(5, 11, 3)
    check("Clés p=5 q=11 e=3 -> n, phi, d",
          (keys["n"], keys["phi"], keys["d"]), (55, 40, 27))
    check("Chiffrer 9", chiffrer_nombre(9, 3, 55), 14)
    check("Déchiffrer 14", dechiffrer_nombre(14, 27, 55), 9)
    check("Chiffrer BSD", chiffrer_mot("BSD", 55, 3), [1, 2, 27])
    check("Déchiffrer 1 2 27", dechiffrer_nombres([1, 2, 27], 55, 27), "BSD")

    # Vérification de e
    check("e=3 valide pour phi=40", is_valid_e(3, 40), True)
    check("e=5 invalide pour phi=40", is_valid_e(5, 40), False)
    check("e=10 invalide pour phi=40", is_valid_e(10, 40), False)

    # Exemple 2 : p = 61, q = 53, e = 17
    keys2 = build_keys(61, 53, 17)
    check("Clés p=61 q=53 e=17 -> n, d",
          (keys2["n"], keys2["d"]), (3233, 2753))
    check("Chiffrer 65", chiffrer_nombre(65, 17, 3233), 2790)

    # Casse de la clé publique sur un vrai message lettre par lettre.
    cipher_bsd = chiffrer_mot("BSD", 3233, 17)
    broken = break_rsa(3233, 17, cipher_bsd)
    check("Casser n=3233 e=17, message chiffré de BSD",
          (min(broken["p"], broken["q"]), max(broken["p"], broken["q"]),
           broken["d"], broken["word"]),
          (53, 61, 2753, "BSD"))

    # Déchiffrement d'un nombre quelconque (exemple du sujet : 65 → 2790).
    check("Déchiffrer 2790", dechiffrer_nombre(2790, 2753, 3233), 65)

    return results


def run_tests(verbose: bool = True) -> bool:
    """Exécute les tests et retourne True si tout passe."""
    results = test_results()
    all_pass = all(result["ok"] for result in results)

    if verbose:
        print("\n=== Tests RSA jouet — TP3 partie A ===")
        for result in results:
            mark = "OK  " if result["ok"] else "FAIL"
            print(f"  [{mark}] {result['name']}")
            if not result["ok"]:
                print(f"         obtenu   : {result['got']}")
                print(f"         attendu  : {result['expected']}")
        print(
            f"\n  Résultat : "
            f"{'tous les tests passent.' if all_pass else 'ÉCHEC — corriger avant de continuer.'}\n"
        )

    return all_pass


# ──────────────────────────────────────────────
# 7. Ligne de commande
# ──────────────────────────────────────────────

def _run_cli(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.tests:
        raise SystemExit(0 if run_tests() else 1)

    if args.keys:
        if args.p is None or args.q is None or args.e is None:
            parser.error("--keys exige --p, --q et --e")
        keys = build_keys(args.p, args.q, args.e)
        print(f"p   = {keys['p']}")
        print(f"q   = {keys['q']}")
        print(f"n   = {keys['n']}")
        print(f"phi = {keys['phi']}")
        print(f"e   = {keys['e']}")
        print(f"d   = {keys['d']}")
        return

    if args.encrypt_word:
        if args.n is None or args.e is None:
            parser.error("--encrypt-word exige --n et --e")
        numbers = chiffrer_mot(args.encrypt_word, args.n, args.e)
        print(format_numbers(numbers))
        return

    if args.decrypt_word:
        if args.n is None or args.d is None:
            parser.error("--decrypt-word exige --n et --d")
        numbers = parse_numbers(args.decrypt_word)
        print(dechiffrer_nombres(numbers, args.n, args.d))
        return

    if args.encrypt_number is not None:
        if args.n is None or args.e is None:
            parser.error("--encrypt-number exige --n et --e")
        print(chiffrer_nombre(args.encrypt_number, args.e, args.n))
        return

    if args.decrypt_number is not None:
        if args.n is None or args.d is None:
            parser.error("--decrypt-number exige --n et --d")
        print(dechiffrer_nombre(args.decrypt_number, args.d, args.n))
        return

    if args.break_rsa:
        if args.n is None or args.e is None or not args.cipher:
            parser.error("--break exige --n, --e et --cipher")
        result = break_rsa(args.n, args.e, parse_numbers(args.cipher))
        print(f"p   = {result['p']}")
        print(f"q   = {result['q']}")
        print(f"phi = {result['phi']}")
        print(f"d   = {result['d']}")
        print(f"mot = {result['word']}")
        return

    parser.print_help()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="CryptoBox TP3 — RSA jouet codé à la main."
    )
    parser.add_argument("--tests", action="store_true", help="lance les tests")
    parser.add_argument("--keys", action="store_true",
                        help="calcule n, phi et d à partir de p, q, e")
    parser.add_argument("--p", type=int, help="premier facteur p")
    parser.add_argument("--q", type=int, help="second facteur q")
    parser.add_argument("--e", type=int, help="exposant public e")
    parser.add_argument("--d", type=int, help="exposant privé d")
    parser.add_argument("--n", type=int, help="module n")
    parser.add_argument("--encrypt-word", metavar="MOT",
                        help="chiffre un mot lettre par lettre")
    parser.add_argument("--decrypt-word", metavar="NOMBRES",
                        help="déchiffre une suite de nombres en mot")
    parser.add_argument("--encrypt-number", type=int, metavar="M",
                        help="chiffre un nombre")
    parser.add_argument("--decrypt-number", type=int, metavar="C",
                        help="déchiffre un nombre")
    parser.add_argument("--break", dest="break_rsa", action="store_true",
                        help="casse une clé publique (n, e) et déchiffre")
    parser.add_argument("--cipher", metavar="NOMBRES",
                        help="message chiffré pour --break")

    args = parser.parse_args()

    try:
        _run_cli(parser, args)
    except ValueError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
