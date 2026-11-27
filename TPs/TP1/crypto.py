"""
CryptoBox — TP 1, Brique 1
============================
Outil de cryptographie : César, Substitution, Transposition.
Interface web Flask + tests automatiques + solveur de challenge.

Usage :
    python crypto.py
"""

import string
from flask import Flask, request, render_template_string

app = Flask(__name__)

ALPHABET = string.ascii_uppercase


# ──────────────────────────────────────────────
# 1. César
# ──────────────────────────────────────────────

def cesar_encrypt(text: str, k: int) -> str:
    """Chiffre `text` avec un décalage de `k` (C = (M + k) mod 26)."""
    k %= 26
    return "".join(ALPHABET[(ALPHABET.index(c) + k) % 26] for c in text)


def cesar_decrypt(text: str, k: int) -> str:
    """Déchiffre un texte chiffré par César avec la clé `k`."""
    return cesar_encrypt(text, -k)


def cesar_bruteforce(text: str) -> list[tuple[int, str]]:
    """Retourne les 25 clés et leurs résultats de déchiffrement."""
    return [(k, cesar_decrypt(text, k)) for k in range(1, 26)]


# ──────────────────────────────────────────────
# 2. Substitution
# ──────────────────────────────────────────────

def substitution_encrypt(text: str, key: str) -> str:
    """Chiffre avec un alphabet de substitution de 26 lettres."""
    table = str.maketrans(ALPHABET, key)
    return text.translate(table)


def substitution_decrypt(text: str, key: str) -> str:
    """Déchiffre avec l'alphabet de substitution inverse."""
    table = str.maketrans(key, ALPHABET)
    return text.translate(table)


# ──────────────────────────────────────────────
# 3. Transposition par colonnes
# ──────────────────────────────────────────────

def transposition_encrypt(text: str, keyword: str) -> str:
    """
    Écrit le message en lignes sous le mot-clé (padding X),
    numérote les colonnes par ordre alphabétique du mot-clé,
    lit chaque colonne de haut en bas dans cet ordre.
    """
    n = len(keyword)
    padded = text + "X" * ((n - len(text) % n) % n)
    rows = [padded[i:i + n] for i in range(0, len(padded), n)]
    # Ordre alphabétique des colonnes (stable en cas de lettres répétées)
    order = sorted(range(n), key=lambda i: keyword[i])
    out = ""
    for col in order:
        for row in range(len(rows)):
            out += rows[row][col]
    return out


def transposition_decrypt(cipher: str, keyword: str) -> str:
    """
    Inverse de transposition_encrypt.
    Reconstruit la grille puis relit ligne par ligne.
    """
    n = len(keyword)
    ncols = n
    nrows = len(cipher) // n  # la grille est carrée en colonnes
    # Ordre alphabétique des colonnes (stable)
    order = sorted(range(ncols), key=lambda i: keyword[i])

    # On reconstruit la grille : pour chaque colonne dans l'ordre de lecture,
    # on place les caractères de haut en bas.
    grid = [[""] * ncols for _ in range(nrows)]
    pos = 0
    for col in order:
        for row in range(nrows):
            grid[row][col] = cipher[pos]
            pos += 1

    # Relire ligne par ligne
    out = ""
    for row in range(nrows):
        for col in range(ncols):
            out += grid[row][col]
    return out


# ──────────────────────────────────────────────
# 4. Tests
# ──────────────────────────────────────────────

def run_tests() -> bool:
    """Vérifie les 3 exemples du sujet."""
    tests = [
        ("César k=3, BONJOUR",
         cesar_encrypt("BONJOUR", 3), "ERQMRXU"),
        ("Substitution QWERTY…, ATTAQUE",
         substitution_encrypt("ATTAQUE", "QWERTYUIOPASDFGHJKLZXCVBNM"),
         "QZZQJXT"),
        ("Transposition PORTE, RENDEZVOUSAMIDI",
         transposition_encrypt("RENDEZVOUSAMIDI", "PORTE"),
         "ESIEVMRZANOIDUD"),
    ]

    all_pass = True
    print("\n=== Tests CryptoBox ===")
    for name, got, expected in tests:
        ok = got == expected
        mark = "OK  " if ok else "FAIL"
        print(f"  [{mark}] {name}: {got} (attendu {expected})")
        if not ok:
            all_pass = False
    print(f"\n  Resultat: {'Tous les tests passent.' if all_pass else 'ECHEC - corriger avant de continuer.'}\n")
    return all_pass


# ──────────────────────────────────────────────
# 5. Challenge — binôme 15
# ──────────────────────────────────────────────

def solve_challenge() -> str:
    """
    Message intercepté : ARJJCHHRNN
    Ordre de déchiffrement (inverse du chiffrement) :
      1. César (k inconnu → force brute)
      2. Substitution (clé XCFOMVNEKSGRWYZTQDLBHAUIP)
      3. Transposition (mot-clé LIVRE)
    """
    intercepted = "ARJJCHHRNN"
    sub_key = "XCFOMVNEKSGRWYZTJQDLBHAUIP"
    trans_key = "LIVRE"

    print("\n=== Challenge - Binome 15 ===")
    print(f"  Message intercepte : {intercepted}\n")
    print("  Force brute Cesar (25 cles) + Substitution + Transposition :\n")

    results = []
    for k in range(1, 26):
        step1 = cesar_decrypt(intercepted, k)
        step2 = substitution_decrypt(step1, sub_key)
        step3 = transposition_decrypt(step2, trans_key)
        print(f"    k={k:2d}  =>  {step3}")
        results.append((k, step3))

    print()
    return results[0][1]


# ──────────────────────────────────────────────
# 6. Interface Flask
# ──────────────────────────────────────────────

PAGE = """<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>CryptoBox — TP1</title>
<style>
  body { font-family: 'Segoe UI', sans-serif; background:#0f172a; color:#e2e8f0; max-width:800px; margin:2rem auto; padding:0 1rem; }
  h1 { text-align:center; color:#38bdf8; }
  h2 { color:#7dd3fc; border-bottom:1px solid #334155; padding-bottom:.3rem; margin-top:2rem; }
  .box { background:#1e293b; border-radius:10px; padding:1.2rem; margin-bottom:1.5rem; }
  label { display:block; margin:.5rem 0 .2rem; font-size:.9rem; color:#94a3b8; }
  input[type=text] { width:100%; padding:.55rem; border-radius:6px; border:1px solid #334155; background:#0f172a; color:#e2e8f0; font-size:1rem; box-sizing:border-box; }
  button { margin-top:.8rem; padding:.55rem 1.1rem; border:none; border-radius:6px; cursor:pointer; font-size:.95rem; }
  .enc { background:#0ea5e9; color:#fff; }
  .dec { background:#22c55e; color:#000; }
  .brute { background:#a855f7; color:#fff; margin-left:.5rem; }
  .result { margin-top:.8rem; padding:.7rem; background:#0f172a; border-radius:6px; font-family:monospace; font-size:1.05rem; white-space:pre-wrap; min-height:1.4em; color:#fbbf24; }
  .brute-results { margin-top:.8rem; max-height:300px; overflow-y:auto; }
  .brute-results div { padding:.3rem .5rem; border-bottom:1px solid #334155; font-family:monospace; }
</style>
</head>
<body>
<h1>🔐 CryptoBox</h1>
<p style="text-align:center;color:#64748b">TP 1 · Brique 1 — César · Substitution · Transposition</p>

<div class="box">
  <h2>César</h2>
  <label>Texte (majuscules A-Z)</label>
  <input type="text" id="cesar-text" placeholder="BONJOUR">
  <label>Clé k (0-25)</label>
  <input type="text" id="cesar-key" placeholder="3">
  <button class="enc" onclick="cesar('enc')">Chiffrer</button>
  <button class="dec" onclick="cesar('dec')">Déchiffrer</button>
  <button class="brute" onclick="cesarBrute()">Force brute</button>
  <div class="result" id="cesar-out"></div>
  <div class="brute-results" id="cesar-brute"></div>
</div>

<div class="box">
  <h2>Substitution</h2>
  <label>Texte (majuscules A-Z)</label>
  <input type="text" id="sub-text" placeholder="ATTAQUE">
  <label>Clé (26 lettres)</label>
  <input type="text" id="sub-key" placeholder="QWERTYUIOPASDFGHJKLZXCVBNM">
  <button class="enc" onclick="sub('enc')">Chiffrer</button>
  <button class="dec" onclick="sub('dec')">Déchiffrer</button>
  <div class="result" id="sub-out"></div>
</div>

<div class="box">
  <h2>Transposition par colonnes</h2>
  <label>Texte (majuscules A-Z)</label>
  <input type="text" id="trans-text" placeholder="RENDEZVOUSAMIDI">
  <label>Mot-clé</label>
  <input type="text" id="trans-key" placeholder="PORTE">
  <button class="enc" onclick="trans('enc')">Chiffrer</button>
  <button class="dec" onclick="trans('dec')">Déchiffrer</button>
  <div class="result" id="trans-out"></div>
</div>

<script>
async function post(path, data) {
  const r = await fetch(path, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(data) });
  return r.json();
}
function show(id, text) { document.getElementById(id).textContent = text; }

async function cesar(mode) {
  const t = document.getElementById('cesar-text').value.toUpperCase().replace(/[^A-Z]/g,'');
  const k = parseInt(document.getElementById('cesar-key').value) || 0;
  const d = await post('/api/cesar', {text:t, key:k, mode});
  show('cesar-out', d.result);
  document.getElementById('cesar-brute').innerHTML = '';
}
async function cesarBrute() {
  const t = document.getElementById('cesar-text').value.toUpperCase().replace(/[^A-Z]/g,'');
  const d = await post('/api/cesar', {text:t, key:0, mode:'brute'});
  let html = '';
  for (const {k, result} of d.bruteforce) html += `<div>k=${String(k).padStart(2,'0')} → ${result}</div>`;
  document.getElementById('cesar-brute').innerHTML = html;
}
async function sub(mode) {
  const t = document.getElementById('sub-text').value.toUpperCase().replace(/[^A-Z]/g,'');
  const k = document.getElementById('sub-key').value.toUpperCase().replace(/[^A-Z]/g,'');
  if (k.length !== 26) { show('sub-out','⚠ Clé doit faire 26 lettres'); return; }
  const d = await post('/api/substitution', {text:t, key:k, mode});
  show('sub-out', d.result);
}
async function trans(mode) {
  const t = document.getElementById('trans-text').value.toUpperCase().replace(/[^A-Z]/g,'');
  const k = document.getElementById('trans-key').value.toUpperCase().replace(/[^A-Z]/g,'');
  const d = await post('/api/transposition', {text:t, key:k, mode});
  show('trans-out', d.result);
}
</script>
</body>
</html>"""


@app.route("/")
def index():
    return render_template_string(PAGE)


@app.route("/api/cesar", methods=["POST"])
def api_cesar():
    d = request.get_json()
    text = d.get("text", "").upper().replace(" ", "")
    k = int(d.get("key", 0))
    mode = d.get("mode", "enc")
    if mode == "brute":
        return {"bruteforce": [{"k": k, "result": r} for k, r in cesar_bruteforce(text)]}
    if mode == "dec":
        return {"result": cesar_decrypt(text, k)}
    return {"result": cesar_encrypt(text, k)}


@app.route("/api/substitution", methods=["POST"])
def api_substitution():
    d = request.get_json()
    text = d.get("text", "").upper().replace(" ", "")
    key = d.get("key", "").upper()
    mode = d.get("mode", "enc")
    if mode == "dec":
        return {"result": substitution_decrypt(text, key)}
    return {"result": substitution_encrypt(text, key)}


@app.route("/api/transposition", methods=["POST"])
def api_transposition():
    d = request.get_json()
    text = d.get("text", "").upper().replace(" ", "")
    key = d.get("key", "").upper()
    mode = d.get("mode", "enc")
    if mode == "dec":
        return {"result": transposition_decrypt(text, key)}
    return {"result": transposition_encrypt(text, key)}


# ──────────────────────────────────────────────
# Point d'entrée
# ──────────────────────────────────────────────

if __name__ == "__main__":
    ok = run_tests()
    if not ok:
        raise SystemExit("Les tests ont échoué — corriger avant de lancer le serveur.")
    solve_challenge()
    app.run(debug=True, port=5000)
