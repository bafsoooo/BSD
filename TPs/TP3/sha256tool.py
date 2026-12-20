"""
CryptoBox — TP 3, Brique 3 · Partie B
=====================================
Empreintes SHA-256 : texte, fichier, comparaison de fichiers et bonus
« mot de passe de 4 lettres ».

On utilise hashlib, la bibliothèque standard de Python, comme demandé
par le sujet.

Usage :
    python sha256tool.py --tests
    python sha256tool.py --text abc
    python sha256tool.py --file README.md
    python sha256tool.py --compare fichier1.txt fichier2.txt
    python sha256tool.py --password <empreinte_sha256>
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import string
import sys
import time
from pathlib import Path

ALPHABET = string.ascii_uppercase
CHUNK_SIZE = 64 * 1024


# ──────────────────────────────────────────────
# 1. Empreintes SHA-256
# ──────────────────────────────────────────────

def sha256_text(text: str) -> str:
    """Calcule l'empreinte SHA-256 d'un texte (encodé en UTF-8)."""
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Calcule l'empreinte SHA-256 d'un bloc d'octets."""
    return hashlib.sha256(data).hexdigest()


def sha256_stream(stream, chunk_size: int = CHUNK_SIZE) -> str:
    """
    Calcule l'empreinte SHA-256 d'un flux binaire, bloc par bloc.

    Utile pour les fichiers volumineux : on ne charge pas tout en mémoire.
    """
    digest = hashlib.sha256()
    while True:
        block = stream.read(chunk_size)
        if not block:
            break
        digest.update(block)
    return digest.hexdigest()


def sha256_file(path: str | Path) -> str:
    """Calcule l'empreinte SHA-256 d'un fichier."""
    with open(path, "rb") as handle:
        return sha256_stream(handle)


# ──────────────────────────────────────────────
# 2. Comparaison de fichiers
# ──────────────────────────────────────────────

def compare_files(path1: str | Path, path2: str | Path) -> dict:
    """
    Compare deux fichiers par leur empreinte SHA-256.

    Retourne les deux empreintes et un booléen `identical`.
    """
    hash1 = sha256_file(path1)
    hash2 = sha256_file(path2)
    return {
        "file1": str(path1),
        "file2": str(path2),
        "hash1": hash1,
        "hash2": hash2,
        "identical": hash1 == hash2,
        "size1": Path(path1).stat().st_size,
        "size2": Path(path2).stat().st_size,
    }


# ──────────────────────────────────────────────
# 3. Bonus — retrouver un mot de passe de 4 lettres
# ──────────────────────────────────────────────

def brute_force_password(
    target_hash: str,
    length: int = 4,
    alphabet: str = ALPHABET,
) -> dict:
    """
    Essaie AAAA, AAAB… jusqu'à ZZZZ et garde le candidat dont l'empreinte
    SHA-256 correspond à `target_hash`.

    Retourne le mot de passe trouvé (ou None), le nombre d'essais et la
    durée du calcul.
    """
    target = str(target_hash).strip().lower()
    if len(target) != 64 or any(ch not in "0123456789abcdef" for ch in target):
        raise ValueError(
            "L'empreinte SHA-256 doit contenir exactement 64 caractères "
            "hexadécimaux."
        )
    if length < 1:
        raise ValueError("La longueur doit être au moins 1.")

    start = time.perf_counter()
    attempts = 0

    for combo in itertools.product(alphabet, repeat=length):
        candidate = "".join(combo)
        attempts += 1
        digest = hashlib.sha256(candidate.encode("ascii")).hexdigest()
        if digest == target:
            return {
                "password": candidate,
                "attempts": attempts,
                "seconds": time.perf_counter() - start,
                "length": length,
            }

    return {
        "password": None,
        "attempts": attempts,
        "seconds": time.perf_counter() - start,
        "length": length,
    }


# ──────────────────────────────────────────────
# 4. Tests
# ──────────────────────────────────────────────

def test_results() -> list[dict]:
    """Vérifie les exemples du sujet, les fichiers et le bonus."""
    import tempfile

    results: list[dict] = []

    def check(name: str, got, expected) -> None:
        results.append({
            "name": name,
            "got": got,
            "expected": expected,
            "ok": got == expected,
        })

    # Exemples du sujet
    check(
        "SHA-256 de « abc »",
        sha256_text("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )
    check(
        "SHA-256 du texte vide",
        sha256_text(""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    check(
        "SHA-256 de « BSD »",
        sha256_text("BSD"),
        "49d9777da612e1f4e9269fa9f93ea324a66f9dcc7722ad812de124ef3f266d93",
    )

    # Fichiers : identiques / modifiés
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        file_a = folder / "a.txt"
        file_b = folder / "b.txt"
        file_c = folder / "c.txt"
        file_a.write_text("abc", encoding="utf-8")
        file_b.write_text("abc", encoding="utf-8")
        file_c.write_text("abd", encoding="utf-8")

        check("SHA-256 du fichier a.txt", sha256_file(file_a), sha256_text("abc"))
        check(
            "Comparer a.txt et b.txt (identiques)",
            compare_files(file_a, file_b)["identical"],
            True,
        )
        check(
            "Comparer a.txt et c.txt (modifiés)",
            compare_files(file_a, file_c)["identical"],
            False,
        )

    # Bonus : l'empreinte de CODE doit redonner CODE.
    bonus = brute_force_password(sha256_text("CODE"), length=4)
    check("Bonus — mot de passe CODE", bonus["password"], "CODE")

    return results


def run_tests(verbose: bool = True) -> bool:
    """Exécute les tests et retourne True si tout passe."""
    results = test_results()
    all_pass = all(result["ok"] for result in results)

    if verbose:
        print("\n=== Tests SHA-256 — TP3 partie B ===")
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
# 5. Ligne de commande
# ──────────────────────────────────────────────

def _run_cli(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.tests:
        raise SystemExit(0 if run_tests() else 1)

    if args.text is not None:
        print(sha256_text(args.text))
        return

    if args.file:
        print(sha256_file(args.file))
        return

    if args.compare:
        result = compare_files(args.compare[0], args.compare[1])
        print(f"Fichier 1 : {result['file1']}")
        print(f"  SHA-256 : {result['hash1']}")
        print(f"Fichier 2 : {result['file2']}")
        print(f"  SHA-256 : {result['hash2']}")
        print(
            "Verdict   : "
            + ("fichiers identiques." if result["identical"]
               else "fichiers différents (modifiés).")
        )
        return

    if args.password:
        result = brute_force_password(args.password, length=args.length)
        if result["password"] is None:
            print("Mot de passe introuvable.")
        else:
            print(f"Mot de passe trouvé : {result['password']}")
        print(f"Essais : {result['attempts']}")
        print(f"Durée  : {result['seconds']:.3f} s")
        return

    parser.print_help()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="CryptoBox TP3 — empreintes SHA-256 et bonus mot de passe."
    )
    parser.add_argument("--tests", action="store_true", help="lance les tests")
    parser.add_argument("--text", metavar="TEXTE",
                        help="empreinte SHA-256 d'un texte")
    parser.add_argument("--file", metavar="FICHIER",
                        help="empreinte SHA-256 d'un fichier")
    parser.add_argument("--compare", nargs=2, metavar=("FICHIER1", "FICHIER2"),
                        help="compare deux fichiers")
    parser.add_argument("--password", metavar="EMPREINTE",
                        help="retrouve un mot de passe de 4 lettres")
    parser.add_argument("--length", type=int, default=4,
                        help="longueur du mot de passe (défaut : 4)")

    args = parser.parse_args()

    try:
        _run_cli(parser, args)
    except FileNotFoundError as exc:
        print(f"Erreur : fichier introuvable : {exc.filename}", file=sys.stderr)
        raise SystemExit(1)
    except (ValueError, OSError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
