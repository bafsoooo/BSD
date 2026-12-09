"""
CryptoBox — TP 3 · interface web Flask
=====================================
RSA jouet + empreintes SHA-256 + bonus mot de passe.

Usage :
    python app.py
"""

from __future__ import annotations

import hashlib
import os

from flask import Flask, jsonify, render_template_string, request

import rsa
import sha256tool

app = Flask(__name__)


def _error(message: str, status: int = 400):
    return jsonify({"error": message}), status


def _int_field(data: dict, name: str) -> int:
    value = data.get(name)
    if value is None or value == "":
        raise ValueError(f"Le champ « {name} » est obligatoire.")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Le champ « {name} » doit être un entier.") from exc


def _upload_hash(storage) -> tuple[str, int]:
    """Empreinte SHA-256 et taille d'un fichier envoyé par le navigateur."""
    digest = hashlib.sha256()
    size = 0
    while True:
        block = storage.stream.read(64 * 1024)
        if not block:
            break
        digest.update(block)
        size += len(block)
    return digest.hexdigest(), size


# ──────────────────────────────────────────────
# Interface (même style que TP1 / TP2)
# ──────────────────────────────────────────────

PAGE = """<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CryptoBox — TP3 · RSA jouet &amp; SHA-256</title>
<style>
  body { font-family: 'Segoe UI', sans-serif; background:#0f172a; color:#e2e8f0; max-width:900px; margin:2rem auto; padding:0 1rem; }
  h1 { text-align:center; color:#38bdf8; }
  h2 { color:#7dd3fc; border-bottom:1px solid #334155; padding-bottom:.3rem; margin-top:0; }
  h3 { color:#bae6fd; font-size:1rem; margin:1.2rem 0 .2rem; }
  .box { background:#1e293b; border-radius:10px; padding:1.2rem; margin-bottom:1.5rem; }
  label { display:block; margin:.5rem 0 .2rem; font-size:.9rem; color:#94a3b8; }
  input[type=text], input[type=number], textarea { width:100%; padding:.55rem; border-radius:6px; border:1px solid #334155; background:#0f172a; color:#e2e8f0; font-size:1rem; box-sizing:border-box; font-family:inherit; }
  input[type=file] { width:100%; padding:.45rem; border-radius:6px; border:1px dashed #334155; background:#0f172a; color:#cbd5e1; box-sizing:border-box; }
  textarea { resize:vertical; min-height:4.5rem; font-family:monospace; }
  button { margin-top:.8rem; padding:.55rem 1.1rem; border:none; border-radius:6px; cursor:pointer; font-size:.95rem; }
  .enc { background:#0ea5e9; color:#fff; }
  .dec { background:#22c55e; color:#000; }
  .brute { background:#a855f7; color:#fff; margin-left:.5rem; }
  .sha { background:#f59e0b; color:#000; }
  .result { margin-top:.8rem; padding:.7rem; background:#0f172a; border-radius:6px; font-family:monospace; font-size:1.02rem; white-space:pre-wrap; overflow-wrap:anywhere; min-height:1.4em; color:#fbbf24; }
  .result:empty { display:none; }
  .key-line { margin-top:.8rem; padding:.7rem; background:#0f172a; border-radius:6px; color:#fbbf24; font-family:monospace; font-size:1.15rem; overflow-wrap:anywhere; }
  .key-line span { color:#94a3b8; font-size:.85rem; font-family:'Segoe UI', sans-serif; margin-right:.4rem; }
  .hint { color:#64748b; font-size:.85rem; margin:.5rem 0 0; }
  .error { color:#f87171; }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:1rem; }
  @media (max-width:700px) { .grid { grid-template-columns:1fr; } }
  .tag { display:inline-block; padding:.1rem .45rem; border-radius:999px; background:#0f172a; color:#22c55e; font-size:.8rem; margin-right:.4rem; }
  .tag.bad { color:#f87171; }
</style>
</head>
<body>
<h1>🔐 CryptoBox</h1>
<p style="text-align:center;color:#64748b">TP 3 · Brique 3 — RSA jouet · empreintes SHA-256 · bonus</p>

<div class="box">
  <h2>RSA — fabriquer les clés</h2>
  <p class="hint">n = p × q · φ = (p − 1)(q − 1) · d tel que (e × d) mod φ = 1.</p>
  <div class="grid">
    <div>
      <label>p</label>
      <input type="number" id="key-p" value="5" min="2">
      <label>q</label>
      <input type="number" id="key-q" value="11" min="2">
    </div>
    <div>
      <label>e</label>
      <input type="number" id="key-e" value="3" min="2">
      <p class="hint">e doit être premier avec φ.</p>
    </div>
  </div>
  <button class="enc" onclick="makeKeys()">Calculer n, φ et d</button>
  <div class="result" id="key-out"></div>
  <p class="hint" id="key-hint"></p>
</div>

<div class="box">
  <h2>RSA — chiffrer / déchiffrer</h2>
  <div class="grid">
    <div>
      <h3>Chiffrer un mot</h3>
      <label>n (module public)</label>
      <input type="number" id="enc-n" value="55" min="26">
      <label>e (exposant public)</label>
      <input type="number" id="enc-e" value="3" min="2">
      <label>Mot (A–Z)</label>
      <input type="text" id="enc-word" value="BSD" spellcheck="false">
      <button class="enc" onclick="encryptWord()">Chiffrer le mot</button>
      <div class="result" id="enc-out"></div>
      <p class="hint" id="enc-hint"></p>
    </div>
    <div>
      <h3>Déchiffrer des nombres</h3>
      <label>n (module)</label>
      <input type="number" id="dec-n" value="55" min="26">
      <label>d (exposant privé)</label>
      <input type="number" id="dec-d" value="27" min="1">
      <label>Nombres (séparés par des espaces ou des virgules)</label>
      <textarea id="dec-numbers" spellcheck="false">1 2 27</textarea>
      <button class="dec" onclick="decryptNumbers()">Déchiffrer les nombres</button>
      <div class="result" id="dec-out"></div>
      <p class="hint" id="dec-hint"></p>
    </div>
  </div>
</div>

<div class="box">
  <h2>RSA — casser une clé publique</h2>
  <p class="hint">
    On donne seulement (n, e) et le message chiffré. L'outil essaie les diviseurs
    de n (2, 3, 4…), retrouve p et q, calcule φ puis d, et déchiffre.
  </p>
  <div class="grid">
    <div>
      <label>n (module public)</label>
      <input type="number" id="break-n" value="3233" min="4">
      <label>e (exposant public)</label>
      <input type="number" id="break-e" value="17" min="2">
    </div>
    <div>
      <label>Message chiffré (un nombre par lettre)</label>
      <textarea id="break-numbers" spellcheck="false" placeholder="Ex. : 1 2100 1211"></textarea>
    </div>
  </div>
  <button class="brute" onclick="breakCipher()">Factoriser et déchiffrer</button>
  <div class="key-line" id="break-key" hidden></div>
  <div class="result" id="break-out"></div>
  <p class="hint" id="break-hint"></p>
</div>

<div class="box">
  <h2>SHA-256 — empreinte d'un texte</h2>
  <label>Texte</label>
  <textarea id="sha-text" spellcheck="false" placeholder="abc"></textarea>
  <button class="sha" onclick="hashText()">Calculer l'empreinte</button>
  <div class="result" id="sha-text-out"></div>
  <p class="hint" id="sha-text-hint"></p>
</div>

<div class="box">
  <h2>SHA-256 — empreinte d'un fichier</h2>
  <label>Fichier</label>
  <input type="file" id="sha-file">
  <button class="sha" onclick="hashFile()">Calculer l'empreinte</button>
  <div class="result" id="sha-file-out"></div>
  <p class="hint" id="sha-file-hint"></p>
</div>

<div class="box">
  <h2>SHA-256 — comparer deux fichiers</h2>
  <label>Premier fichier</label>
  <input type="file" id="cmp-file1">
  <label>Second fichier</label>
  <input type="file" id="cmp-file2">
  <button class="sha" onclick="compareFiles()">Comparer</button>
  <div class="key-line" id="cmp-verdict" hidden></div>
  <div class="result" id="cmp-out"></div>
  <p class="hint" id="cmp-hint"></p>
</div>

<div class="box">
  <h2>Bonus — retrouver un mot de passe de 4 lettres</h2>
  <p class="hint">
    Le programme essaie AAAA, AAAB… jusqu'à ZZZZ et garde le candidat dont
    l'empreinte SHA-256 correspond.
  </p>
  <label>Empreinte SHA-256 du mot de passe (64 caractères hexadécimaux)</label>
  <input type="text" id="pwd-hash" spellcheck="false" placeholder="empreinte SHA-256…">
  <label>Longueur (4 par défaut)</label>
  <input type="number" id="pwd-length" value="4" min="1" max="5" style="max-width:8rem">
  <button class="brute" onclick="findPassword()">Retrouver le mot de passe</button>
  <div class="key-line" id="pwd-found" hidden></div>
  <div class="result" id="pwd-out"></div>
  <p class="hint" id="pwd-hint"></p>
</div>

<script>
async function post(path, data) {
  const r = await fetch(path, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(data) });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || ('Erreur HTTP ' + r.status));
  return d;
}
async function postForm(path, formData) {
  const r = await fetch(path, { method:'POST', body: formData });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || ('Erreur HTTP ' + r.status));
  return d;
}
function show(id, text) { document.getElementById(id).textContent = text; }
function fail(id, message) { const e = document.getElementById(id); e.textContent = message; e.classList.add('error'); }
function clearError(id) { document.getElementById(id).classList.remove('error'); }

async function makeKeys() {
  clearError('key-hint');
  try {
    const d = await post('/api/rsa/keys', {
      p: document.getElementById('key-p').value,
      q: document.getElementById('key-q').value,
      e: document.getElementById('key-e').value,
    });
    show('key-out',
      'n = ' + d.n + '\\nphi = ' + d.phi + '\\nd = ' + d.d +
      '\\n\\nClé publique  : (n = ' + d.n + ', e = ' + d.e + ')' +
      '\\nClé privée    : (n = ' + d.n + ', d = ' + d.d + ')');
    show('key-hint', 'e = ' + d.e + ' est valide : aucun diviseur commun avec phi.');
  } catch (e) { show('key-out', ''); fail('key-hint', e.message); }
}

async function encryptWord() {
  clearError('enc-hint');
  try {
    const d = await post('/api/rsa/encrypt', {
      n: document.getElementById('enc-n').value,
      e: document.getElementById('enc-e').value,
      word: document.getElementById('enc-word').value,
    });
    show('enc-out', d.numbers_text);
    show('enc-hint', d.word.length + ' lettre(s) chiffrée(s) séparément.');
  } catch (e) { show('enc-out', ''); fail('enc-hint', e.message); }
}

async function decryptNumbers() {
  clearError('dec-hint');
  try {
    const d = await post('/api/rsa/decrypt', {
      n: document.getElementById('dec-n').value,
      d: document.getElementById('dec-d').value,
      numbers: document.getElementById('dec-numbers').value,
    });
    show('dec-out', d.word);
    show('dec-hint', d.numbers.length + ' nombre(s) déchiffré(s).');
  } catch (e) { show('dec-out', ''); fail('dec-hint', e.message); }
}

async function breakCipher() {
  clearError('break-hint');
  const keyLine = document.getElementById('break-key');
  try {
    const d = await post('/api/rsa/break', {
      n: document.getElementById('break-n').value,
      e: document.getElementById('break-e').value,
      numbers: document.getElementById('break-numbers').value,
    });
    keyLine.hidden = false;
    keyLine.innerHTML = '<span>Mot trouvé</span>' + d.word;
    show('break-out',
      'p = ' + d.p + '\\nq = ' + d.q + '\\nphi = ' + d.phi +
      '\\nd = ' + d.d + '\\n\\nClé privée reconstruite : (n = ' + d.n + ', d = ' + d.d + ')');
    show('break-hint', 'n factorisé par essais successifs des diviseurs 2, 3, 4…');
  } catch (e) {
    keyLine.hidden = true;
    show('break-out', '');
    fail('break-hint', e.message);
  }
}

async function hashText() {
  clearError('sha-text-hint');
  try {
    const d = await post('/api/sha/text', { text: document.getElementById('sha-text').value });
    show('sha-text-out', d.hash);
    show('sha-text-hint', d.bytes + ' octet(s) en UTF-8.');
  } catch (e) { show('sha-text-out', ''); fail('sha-text-hint', e.message); }
}

async function hashFile() {
  clearError('sha-file-hint');
  const input = document.getElementById('sha-file');
  if (!input.files.length) { fail('sha-file-hint', 'Choisissez un fichier.'); return; }
  const data = new FormData();
  data.append('file', input.files[0]);
  try {
    const d = await postForm('/api/sha/file', data);
    show('sha-file-out', d.hash);
    show('sha-file-hint', d.name + ' · ' + d.size + ' octet(s).');
  } catch (e) { show('sha-file-out', ''); fail('sha-file-hint', e.message); }
}

async function compareFiles() {
  clearError('cmp-hint');
  const input1 = document.getElementById('cmp-file1');
  const input2 = document.getElementById('cmp-file2');
  if (!input1.files.length || !input2.files.length) {
    fail('cmp-hint', 'Choisissez les deux fichiers.'); return;
  }
  const data = new FormData();
  data.append('file1', input1.files[0]);
  data.append('file2', input2.files[0]);
  try {
    const d = await postForm('/api/sha/compare', data);
    const verdict = document.getElementById('cmp-verdict');
    verdict.hidden = false;
    verdict.innerHTML = '<span>Verdict</span>' + (d.identical ? '✔ fichiers identiques' : '✘ fichiers différents (modifiés)');
    show('cmp-out',
      d.name1 + '\\nSHA-256 : ' + d.hash1 +
      '\\n\\n' + d.name2 + '\\nSHA-256 : ' + d.hash2);
    show('cmp-hint', d.size1 + ' octet(s) / ' + d.size2 + ' octet(s).');
  } catch (e) {
    document.getElementById('cmp-verdict').hidden = true;
    show('cmp-out', '');
    fail('cmp-hint', e.message);
  }
}

async function findPassword() {
  clearError('pwd-hint');
  const found = document.getElementById('pwd-found');
  try {
    const d = await post('/api/brute', {
      hash: document.getElementById('pwd-hash').value,
      length: document.getElementById('pwd-length').value,
    });
    if (!d.password) {
      found.hidden = true;
      show('pwd-out', '');
      fail('pwd-hint', 'Aucun mot de passe trouvé pour cette empreinte.');
      return;
    }
    found.hidden = false;
    found.innerHTML = '<span>Mot de passe trouvé</span>' + d.password;
    show('pwd-out', d.attempts + ' essai(s) en ' + d.seconds.toFixed(3) + ' s.');
    show('pwd-hint', 'Longueur testée : ' + d.length + ' lettre(s) majuscule(s).');
  } catch (e) {
    found.hidden = true;
    show('pwd-out', '');
    fail('pwd-hint', e.message);
  }
}
</script>
</body>
</html>"""


# ──────────────────────────────────────────────
# Routes API — RSA
# ──────────────────────────────────────────────

@app.get("/")
def index():
    return render_template_string(PAGE)


@app.post("/api/rsa/keys")
def api_rsa_keys():
    data = request.get_json(silent=True) or {}
    try:
        p = _int_field(data, "p")
        q = _int_field(data, "q")
        e = _int_field(data, "e")
        keys = rsa.build_keys(p, q, e)
    except ValueError as exc:
        return _error(str(exc))
    return jsonify(keys)


@app.post("/api/rsa/encrypt")
def api_rsa_encrypt():
    data = request.get_json(silent=True) or {}
    try:
        n = _int_field(data, "n")
        e = _int_field(data, "e")
        word = rsa.clean_word(data.get("word", ""))
        numbers = rsa.chiffrer_mot(word, n, e)
    except ValueError as exc:
        return _error(str(exc))
    return jsonify({
        "word": word,
        "numbers": numbers,
        "numbers_text": rsa.format_numbers(numbers),
    })


@app.post("/api/rsa/decrypt")
def api_rsa_decrypt():
    data = request.get_json(silent=True) or {}
    try:
        n = _int_field(data, "n")
        d = _int_field(data, "d")
        numbers = rsa.parse_numbers(data.get("numbers", ""))
        word = rsa.dechiffrer_nombres(numbers, n, d)
    except ValueError as exc:
        return _error(str(exc))
    return jsonify({"word": word, "numbers": numbers})


@app.post("/api/rsa/break")
def api_rsa_break():
    data = request.get_json(silent=True) or {}
    try:
        n = _int_field(data, "n")
        e = _int_field(data, "e")
        numbers = rsa.parse_numbers(data.get("numbers", ""))
        result = rsa.break_rsa(n, e, numbers)
    except ValueError as exc:
        return _error(str(exc))
    return jsonify(result)


# ──────────────────────────────────────────────
# Routes API — SHA-256
# ──────────────────────────────────────────────

@app.post("/api/sha/text")
def api_sha_text():
    data = request.get_json(silent=True) or {}
    text = data.get("text", "")
    if not isinstance(text, str):
        return _error("Le texte doit être une chaîne.")
    return jsonify({
        "hash": sha256tool.sha256_text(text),
        "bytes": len(text.encode("utf-8")),
    })


@app.post("/api/sha/file")
def api_sha_file():
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        return _error("Aucun fichier reçu.")
    digest, size = _upload_hash(upload)
    return jsonify({"name": upload.filename, "size": size, "hash": digest})


@app.post("/api/sha/compare")
def api_sha_compare():
    upload1 = request.files.get("file1")
    upload2 = request.files.get("file2")
    if upload1 is None or not upload1.filename:
        return _error("Le premier fichier est manquant.")
    if upload2 is None or not upload2.filename:
        return _error("Le second fichier est manquant.")

    hash1, size1 = _upload_hash(upload1)
    hash2, size2 = _upload_hash(upload2)
    return jsonify({
        "name1": upload1.filename,
        "name2": upload2.filename,
        "size1": size1,
        "size2": size2,
        "hash1": hash1,
        "hash2": hash2,
        "identical": hash1 == hash2,
    })


# ──────────────────────────────────────────────
# Routes API — bonus mot de passe
# ──────────────────────────────────────────────

@app.post("/api/brute")
def api_brute():
    data = request.get_json(silent=True) or {}
    target = data.get("hash", "")
    try:
        length = int(data.get("length", 4))
    except (TypeError, ValueError):
        return _error("La longueur doit être un entier.")
    if not 1 <= length <= 5:
        return _error("La longueur doit être comprise entre 1 et 5.")

    try:
        result = sha256tool.brute_force_password(target, length=length)
    except ValueError as exc:
        return _error(str(exc))
    return jsonify(result)


# ──────────────────────────────────────────────
# Point d'entrée
# ──────────────────────────────────────────────

if __name__ == "__main__":
    ok_rsa = rsa.run_tests()
    ok_sha = sha256tool.run_tests()
    if not (ok_rsa and ok_sha):
        raise SystemExit("Les tests ont échoué — corriger avant de lancer le serveur.")

    print("=== Exemples ===")
    keys = rsa.build_keys(5, 11, 3)
    print(f"  p=5 q=11 e=3  -> n={keys['n']} phi={keys['phi']} d={keys['d']}")
    print(f"  BSD chiffré   -> {rsa.format_numbers(rsa.chiffrer_mot('BSD', 55, 3))}")
    print(f"  SHA-256(abc)  -> {sha256tool.sha256_text('abc')}")
    print("\n  Interface : http://localhost:5002\n")

    port = int(os.environ.get("PORT", "5002"))
    app.run(debug=True, port=port, use_reloader=False)
