"""
CryptoBox — TP 2, Brique 2
==========================
Module Vigenère + casseur automatique.

Partie A : chiffrer / déchiffrer avec une clé.
Partie B : retrouver la clé d'un texte chiffré (longueur connue, puis inconnue).

Aucune bibliothèque de cryptographie : tout est codé à la main.

Usage :
    python vigenere.py --tests
    python vigenere.py --encrypt "ATTAQUE A L AUBE" --key CLE
    python vigenere.py --decrypt "CEXCBYG L P CFFG" --key CLE
    python vigenere.py --break "TEXTE CHIFFRE" --length 5
    python vigenere.py --auto "TEXTE CHIFFRE"
"""

from __future__ import annotations

import argparse
import string
import unicodedata
from collections import Counter

ALPHABET = string.ascii_uppercase
E_INDEX = ALPHABET.index("E")

# Fréquences des lettres en français (en proportions).
# Elles servent uniquement au bonus (choix de la longueur de clé).
FRENCH_FREQ = {
    "A": 0.08195, "B": 0.00901, "C": 0.03389, "D": 0.03668,
    "E": 0.14715, "F": 0.01066, "G": 0.00866, "H": 0.00737,
    "I": 0.07529, "J": 0.00613, "K": 0.00049, "L": 0.05456,
    "M": 0.02966, "N": 0.07095, "O": 0.05378, "P": 0.03021,
    "Q": 0.01362, "R": 0.06553, "S": 0.07948, "T": 0.07244,
    "U": 0.06311, "V": 0.01838, "W": 0.00074, "X": 0.00427,
    "Y": 0.00128, "Z": 0.00326,
}

# Texte de démonstration : même début que l'exemple du sujet.
DEMO_PLAINTEXT = (
    "LA SECURITE DES DONNEES REPOSE SUR TROIS PRINCIPES ESSENTIELS. "
    "LA CONFIDENTIALITE GARANTIT QUE SEULES LES PERSONNES AUTORISEES "
    "PEUVENT LIRE L INFORMATION. L INTEGRITE ASSURE QUE LES DONNEES "
    "NE SONT PAS MODIFIEES SANS AUTORISATION. LA DISPONIBILITE PERMET "
    "AUX UTILISATEURS D ACCEDER AUX SERVICES QUAND ILS EN ONT BESOIN. "
    "CES TROIS PILIERS FORMENT LA BASE DE TOUTE POLITIQUE DE SECURITE. "
    "UNE ENTREPRISE DOIT PROTEGER SES DONNEES CONTRE LES ACCES NON "
    "AUTORISES ET LES ATTAQUES INFORMATIQUES."
)
DEMO_KEY = "QZKVM"


# ──────────────────────────────────────────────
# 1. Normalisation
# ──────────────────────────────────────────────

def normalize(text: str) -> str:
    """
    Met le texte en majuscules et retire les accents.

    Les espaces, chiffres et signes de ponctuation sont conservés tels quels.
    Exemple : « Clé à l'école » → « CLE A L'ECOLE ».
    """
    text = (
        text.replace("œ", "oe").replace("Œ", "OE")
        .replace("æ", "ae").replace("Æ", "AE")
    )
    decomposed = unicodedata.normalize("NFD", text)
    without_accents = "".join(
        ch for ch in decomposed if unicodedata.category(ch) != "Mn"
    )
    return without_accents.upper()


def letters_only(text: str) -> str:
    """Retourne uniquement les lettres A–Z du texte normalisé."""
    return "".join(ch for ch in normalize(text) if ch in ALPHABET)


def _key_letters(key: str) -> str:
    """Normalise la clé et vérifie qu'elle contient au moins une lettre."""
    key_letters = letters_only(key)
    if not key_letters:
        raise ValueError("La clé doit contenir au moins une lettre.")
    return key_letters


# ──────────────────────────────────────────────
# 2. Vigenère — chiffrement / déchiffrement
# ──────────────────────────────────────────────

def _transform(text: str, key: str, sign: int) -> str:
    """
    Applique Vigenère lettre par lettre.

    `sign` vaut +1 pour chiffrer, -1 pour déchiffrer.
    Les caractères non alphabétiques sont recopiés et ne consomment pas
    de lettre de clé.
    """
    text = normalize(text)
    key_letters = _key_letters(key)
    out: list[str] = []
    key_index = 0

    for ch in text:
        if ch in ALPHABET:
            shift = ALPHABET.index(key_letters[key_index % len(key_letters)])
            out.append(ALPHABET[(ALPHABET.index(ch) + sign * shift) % 26])
            key_index += 1
        else:
            out.append(ch)

    return "".join(out)


def vigenere_encrypt(text: str, key: str) -> str:
    """Chiffre `text` avec la clé Vigenère `key`."""
    return _transform(text, key, +1)


def vigenere_decrypt(text: str, key: str) -> str:
    """Déchiffre `text` avec la clé Vigenère `key`."""
    return _transform(text, key, -1)


def build_trace(
    text: str,
    key: str,
    mode: str = "enc",
    limit: int | None = None,
) -> list[dict]:
    """
    Construit le détail lettre par lettre pour l'interface.

    Chaque entrée contient :
        in    : caractère d'entrée (message si enc, chiffré si dec)
        key   : lettre de clé utilisée, ou None pour un caractère recopié
        out   : caractère de sortie
        letter: True si le caractère est une lettre A–Z

    `limit` permet de ne construire que le début du détail (utile pour
    les très longs textes collés dans l'interface).
    """
    if limit is not None and limit <= 0:
        return []

    text = normalize(text)
    key_letters = _key_letters(key)
    trace: list[dict] = []
    key_index = 0

    for ch in text:
        if ch in ALPHABET:
            k = key_letters[key_index % len(key_letters)]
            sign = -1 if mode == "dec" else +1
            out = ALPHABET[(ALPHABET.index(ch) + sign * ALPHABET.index(k)) % 26]
            trace.append({"in": ch, "key": k, "out": out, "letter": True})
            key_index += 1
        else:
            trace.append({"in": ch, "key": None, "out": ch, "letter": False})

        if limit is not None and len(trace) >= limit:
            break

    return trace


# ──────────────────────────────────────────────
# 3. Partie B — casser Vigenère (longueur connue)
# ──────────────────────────────────────────────

def split_columns(cipher: str, length: int) -> list[str]:
    """
    Découpe les lettres du texte chiffré en `length` colonnes.

    Colonne 1 : lettres 1, 1+L, 1+2L…
    Colonne 2 : lettres 2, 2+L, 2+2L…
    """
    if length < 1:
        raise ValueError("La longueur de clé doit être au moins 1.")
    letters = letters_only(cipher)
    return [letters[i::length] for i in range(length)]


def _chi_squared_for_shift(column: str, shift: int) -> float:
    """Khi² de la colonne déchiffrée avec un décalage donné."""
    decrypted = "".join(
        ALPHABET[(ALPHABET.index(ch) - shift) % 26] for ch in column
    )
    return french_score(decrypted)


def analyze_column(column: str) -> dict:
    """
    Analyse une colonne : fréquence des lettres et lettre de clé associée.

    Méthode du sujet : la lettre la plus fréquente est un E chiffré, donc
    décalage = (lettre fréquente − E) mod 26.

    Vérification : sur un échantillon court, une autre lettre peut être
    plus fréquente que E par hasard. On teste donc chaque lettre présente
    dans la colonne comme candidat « E chiffré » et on garde le décalage
    dont le texte déchiffré a la distribution la plus française (khi²).
    La méthode directe reste affichée pour rester fidèle au sujet.
    """
    if not column:
        return {
            "total": 0,
            "top": [],
            "most_frequent": None,
            "count": 0,
            "frequency_shift": 0,
            "frequency_key_letter": "A",
            "shift": 0,
            "key_letter": "A",
            "corrected": False,
        }

    counts = Counter(column)
    # Tri : effectif décroissant, puis ordre alphabétique (stable et reproductible).
    top = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:3]
    most_frequent, count = top[0]
    frequency_shift = (ALPHABET.index(most_frequent) - E_INDEX) % 26

    # Vérification par khi² : on ne teste que les lettres réellement présentes.
    # Pour une colonne très courte, le khi² n'est pas fiable : on garde la
    # méthode directe.
    shift = frequency_shift
    corrected = False
    if len(column) >= 5:
        scored = []
        for letter in sorted(counts):
            candidate_shift = (ALPHABET.index(letter) - E_INDEX) % 26
            score = _chi_squared_for_shift(column, candidate_shift)
            scored.append((score, candidate_shift))
        best_score, best_shift = min(
            scored,
            key=lambda item: (item[0], item[1] != frequency_shift),
        )
        frequency_score = _chi_squared_for_shift(column, frequency_shift)
        # On ne corrige que si le gain est net (évite de remplacer la
        # méthode du sujet par du bruit sur des colonnes moyennes).
        if best_shift != frequency_shift and best_score < frequency_score * 0.75:
            shift = best_shift
            corrected = True

    return {
        "total": len(column),
        "top": [
            {"letter": letter, "count": n, "ratio": n / len(column)}
            for letter, n in top
        ],
        "most_frequent": most_frequent,
        "count": count,
        "frequency_shift": frequency_shift,
        "frequency_key_letter": ALPHABET[frequency_shift],
        "shift": shift,
        "key_letter": ALPHABET[shift],
        "corrected": corrected,
    }


def recover_key(cipher: str, length: int) -> tuple[str, list[dict]]:
    """
    Retrouve la clé de longueur `length`.

    Retourne (clé, détail des colonnes).
    """
    columns = split_columns(cipher, length)
    details: list[dict] = []

    for index, column in enumerate(columns, start=1):
        analysis = analyze_column(column)
        analysis["index"] = index
        details.append(analysis)

    key = "".join(detail["key_letter"] for detail in details)
    return key, details


def break_vigenere(cipher: str, length: int) -> dict:
    """
    Casse un texte Vigenère dont la longueur de clé est connue.

    Retourne la clé, le texte déchiffré et l'analyse de chaque colonne.
    """
    key, columns = recover_key(cipher, length)
    plaintext = vigenere_decrypt(cipher, key)
    return {
        "length": length,
        "key": key,
        "plaintext": plaintext,
        "columns": columns,
    }


# ──────────────────────────────────────────────
# 4. Bonus — longueur de clé inconnue
# ──────────────────────────────────────────────

def index_of_coincidence(letters: str) -> float:
    """
    Indice de coïncidence d'une suite de lettres.

    En français, il vaut environ 0,074 ; pour un texte uniforme, 0,038.
    """
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def french_score(text: str) -> float:
    """
    Score de vraisemblance française (khi² sur les lettres).

    Plus le score est bas, plus la distribution ressemble à du français.
    """
    letters = letters_only(text)
    if not letters:
        return float("inf")

    n = len(letters)
    counts = Counter(letters)
    total = sum(FRENCH_FREQ.values())

    chi = 0.0
    for letter in ALPHABET:
        expected = FRENCH_FREQ[letter] / total * n
        observed = counts.get(letter, 0)
        chi += (observed - expected) ** 2 / expected
    return chi


def _average_column_ic(cipher: str, length: int) -> float:
    """Indice de coïncidence moyen des colonnes pour une longueur donnée."""
    columns = split_columns(cipher, length)
    if not columns:
        return 0.0
    return sum(index_of_coincidence(column) for column in columns) / len(columns)


def break_unknown_length(
    cipher: str,
    min_length: int = 2,
    max_length: int = 10,
) -> dict:
    """
    Bonus : retrouve la longueur et la clé sans les connaître.

    Méthode :
      1. Essayer chaque longueur L entre min_length et max_length.
      2. Pour chaque L, casser le texte et calculer l'indice de coïncidence
         moyen des colonnes + le score français du texte déchiffré.
      3. Garder la plus petite longueur dont l'indice est proche du meilleur
         et dont le texte est lisible.
    """
    if min_length < 1:
        raise ValueError("La longueur minimale doit être au moins 1.")
    if max_length < min_length:
        raise ValueError("La longueur maximale doit être ≥ la longueur minimale.")
    if not letters_only(cipher):
        raise ValueError("Le texte chiffré doit contenir au moins une lettre.")

    candidates: list[dict] = []

    for length in range(min_length, max_length + 1):
        result = break_vigenere(cipher, length)
        result["ic"] = _average_column_ic(cipher, length)
        result["score"] = french_score(result["plaintext"])
        candidates.append(result)

    best_ic = max(candidate["ic"] for candidate in candidates)
    best_score = min(candidate["score"] for candidate in candidates)

    # Un vrai découpage a un IC nettement plus haut que les mauvais.
    ic_threshold = max(0.055, best_ic * 0.85)
    # Et son texte déchiffré doit rester lisible.
    score_limit = max(best_score * 1.5 + 25.0, 60.0)

    good = [
        candidate for candidate in candidates
        if candidate["ic"] >= ic_threshold and candidate["score"] <= score_limit
    ]
    if not good:
        good = [candidate for candidate in candidates if candidate["score"] <= score_limit]
    if not good:
        good = candidates

    # La plus petite longueur lisible : c'est la période fondamentale de la clé.
    best = min(good, key=lambda candidate: candidate["length"])

    return {
        "best": best,
        "candidates": candidates,
        "min_length": min_length,
        "max_length": max_length,
    }


# ──────────────────────────────────────────────
# 5. Vecteurs de test
# ──────────────────────────────────────────────

TEST_VECTORS = [
    ("ATTAQUE A L AUBE", "CLE", "CEXCBYG L P CFFG"),
    ("Rendez-vous à 14h, porte B", "LUNE", "CYAHPT-ISFM N 14L, AIEXP V"),
    ("WACH NE9RAW", "TP", "PPVW GT9KPP"),
    ("La clé est cachée.", "SECRET", "DE ECI XKX ERGAWI."),
    ("Bonjour, ça va ?", "TP", "UDGYHJK, RT KT ?"),
]


def test_results() -> list[dict]:
    """Vérifie les 5 vecteurs du sujet + les conventions + le casseur."""
    results: list[dict] = []

    for message, key, expected in TEST_VECTORS:
        got = vigenere_encrypt(message, key)
        results.append({
            "name": f"Chiffrer « {message} » avec {key}",
            "got": got,
            "expected": expected,
            "ok": got == expected,
        })

        # Le déchiffrement doit retrouver le message normalisé.
        expected_plain = normalize(message)
        decrypted = vigenere_decrypt(expected, key)
        results.append({
            "name": f"Déchiffrer « {expected} » avec {key}",
            "got": decrypted,
            "expected": expected_plain,
            "ok": decrypted == expected_plain,
        })

    # Convention 1 : majuscules et accents retirés.
    normalized = normalize("Clé à l'école")
    results.append({
        "name": "Normalisation « Clé à l'école »",
        "got": normalized,
        "expected": "CLE A L'ECOLE",
        "ok": normalized == "CLE A L'ECOLE",
    })

    # Convention 2 et 3 : ponctuation recopiée, clé qui saute les non-lettres.
    got = vigenere_encrypt("LA CLE, 14H", "TP")
    results.append({
        "name": "La clé saute espaces, virgule et chiffres",
        "got": got,
        "expected": "EP VAX, 14W",
        "ok": got == "EP VAX, 14W",
    })

    # Partie B : le casseur retrouve la clé de la démo.
    demo_cipher = vigenere_encrypt(DEMO_PLAINTEXT, DEMO_KEY)
    broken = break_vigenere(demo_cipher, len(DEMO_KEY))
    results.append({
        "name": f"Casseur — longueur {len(DEMO_KEY)} connue",
        "got": broken["key"],
        "expected": DEMO_KEY,
        "ok": broken["key"] == DEMO_KEY,
    })

    # Bonus : la longueur inconnue est retrouvée.
    auto = break_unknown_length(demo_cipher, 2, 10)
    results.append({
        "name": "Bonus — longueur inconnue",
        "got": f"L={auto['best']['length']} clé={auto['best']['key']}",
        "expected": f"L={len(DEMO_KEY)} clé={DEMO_KEY}",
        "ok": auto["best"]["length"] == len(DEMO_KEY) and auto["best"]["key"] == DEMO_KEY,
    })

    return results


def run_tests(verbose: bool = True) -> bool:
    """Exécute les tests et retourne True si tout passe."""
    results = test_results()
    all_pass = all(result["ok"] for result in results)

    if verbose:
        print("\n=== Tests Vigenère — TP2 ===")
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
# 6. Démo
# ──────────────────────────────────────────────

def demo_payload() -> dict:
    """Retourne le texte chiffré de démonstration et sa solution."""
    cipher = vigenere_encrypt(DEMO_PLAINTEXT, DEMO_KEY)
    return {
        "plaintext": DEMO_PLAINTEXT,
        "cipher": cipher,
        "key": DEMO_KEY,
        "length": len(DEMO_KEY),
    }


# ──────────────────────────────────────────────
# 7. Ligne de commande
# ──────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="CryptoBox TP2 — Vigenère et casseur automatique."
    )
    parser.add_argument("--tests", action="store_true", help="lance les tests")
    parser.add_argument("--encrypt", metavar="TEXTE", help="chiffre un texte")
    parser.add_argument("--decrypt", metavar="TEXTE", help="déchiffre un texte")
    parser.add_argument("--break", dest="break_text", metavar="TEXTE",
                        help="casse un texte avec une longueur de clé connue")
    parser.add_argument("--auto", metavar="TEXTE",
                        help="casse un texte avec une longueur de clé inconnue")
    parser.add_argument("--key", help="clé Vigenère")
    parser.add_argument("--length", type=int, default=5,
                        help="longueur de clé pour --break (défaut : 5)")
    parser.add_argument("--min-length", type=int, default=2)
    parser.add_argument("--max-length", type=int, default=10)
    parser.add_argument("--demo", action="store_true", help="affiche la démo")

    args = parser.parse_args()

    if args.tests:
        raise SystemExit(0 if run_tests() else 1)

    if args.demo:
        demo = demo_payload()
        print(f"Clé        : {demo['key']}")
        print(f"Longueur   : {demo['length']}")
        print(f"Chiffré    : {demo['cipher']}")
        print(f"Déchiffré  : {demo['plaintext']}")
        return

    if args.encrypt or args.decrypt:
        if not args.key:
            parser.error("--key est obligatoire avec --encrypt/--decrypt")
        if args.encrypt:
            print(vigenere_encrypt(args.encrypt, args.key))
        else:
            print(vigenere_decrypt(args.decrypt, args.key))
        return

    if args.break_text:
        result = break_vigenere(args.break_text, args.length)
        print(f"Clé trouvée : {result['key']}")
        print(f"Texte       : {result['plaintext']}")
        return

    if args.auto:
        result = break_unknown_length(args.auto, args.min_length, args.max_length)
        best = result["best"]
        print(f"Longueur trouvée : {best['length']}")
        print(f"Clé trouvée      : {best['key']}")
        print(f"Texte            : {best['plaintext']}")
        return

    parser.print_help()


if __name__ == "__main__":
    main()
