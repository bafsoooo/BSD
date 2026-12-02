"""
CryptoBox — TP 2 · interface web Flask
=====================================
Lance le serveur, les tests et l'interface Vigenère / casseur / bonus.

Usage :
    python app.py
"""

from __future__ import annotations

import os

from flask import Flask, jsonify, render_template_string, request

import vigenere

app = Flask(__name__)


def _json_error(message: str, status: int = 400):
    return jsonify({"error": message}), status


# ──────────────────────────────────────────────
# Interface (même style que TP1)
# ──────────────────────────────────────────────

PAGE = """<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CryptoBox — TP2 · Vigenère</title>
<style>
  body { font-family: 'Segoe UI', sans-serif; background:#0f172a; color:#e2e8f0; max-width:800px; margin:2rem auto; padding:0 1rem; }
  h1 { text-align:center; color:#38bdf8; }
  h2 { color:#7dd3fc; border-bottom:1px solid #334155; padding-bottom:.3rem; margin-top:0; }
  .box { background:#1e293b; border-radius:10px; padding:1.2rem; margin-bottom:1.5rem; }
  label { display:block; margin:.5rem 0 .2rem; font-size:.9rem; color:#94a3b8; }
  input[type=text], input[type=number], textarea { width:100%; padding:.55rem; border-radius:6px; border:1px solid #334155; background:#0f172a; color:#e2e8f0; font-size:1rem; box-sizing:border-box; font-family:inherit; }
  textarea { resize:vertical; min-height:4.5rem; font-family:monospace; }
  button { margin-top:.8rem; padding:.55rem 1.1rem; border:none; border-radius:6px; cursor:pointer; font-size:.95rem; }
  .enc { background:#0ea5e9; color:#fff; }
  .dec { background:#22c55e; color:#000; }
  .brute { background:#a855f7; color:#fff; margin-left:.5rem; }
  .result { margin-top:.8rem; padding:.7rem; background:#0f172a; border-radius:6px; font-family:monospace; font-size:1.05rem; white-space:pre-wrap; min-height:1.4em; color:#fbbf24; }
  .result:empty { display:none; }
  .key-line { margin-top:.8rem; padding:.7rem; background:#0f172a; border-radius:6px; color:#fbbf24; font-family:monospace; font-size:1.2rem; }
  .key-line span { color:#94a3b8; font-size:.85rem; font-family:'Segoe UI', sans-serif; margin-right:.4rem; }
  .hint { color:#64748b; font-size:.85rem; margin:.5rem 0 0; }
  .error { color:#f87171; }
  table { width:100%; border-collapse:collapse; margin-top:.8rem; font-family:monospace; font-size:.9rem; }
  th, td { padding:.4rem .5rem; border-bottom:1px solid #334155; text-align:left; }
  th { color:#94a3b8; font-weight:600; font-family:'Segoe UI', sans-serif; }
  tr.chosen td { color:#22c55e; }
  .table-wrap { max-height:320px; overflow-y:auto; margin-top:.8rem; }
  .table-wrap table { margin-top:0; }
  .small { font-size:.85rem; color:#94a3b8; }
</style>
</head>
<body>
<h1>🔐 CryptoBox</h1>
<p style="text-align:center;color:#64748b">TP 2 · Brique 2 — Vigenère · casseur · bonus</p>

<div class="box">
  <h2>Vigenère</h2>
  <label>Message ou texte chiffré (accents retirés automatiquement)</label>
  <textarea id="vig-text" spellcheck="false" placeholder="ATTAQUE A L AUBE"></textarea>
  <label>Clé (lettres A-Z ; la clé saute espaces, chiffres et ponctuation)</label>
  <input type="text" id="vig-key" value="CLE" spellcheck="false" placeholder="CLE">
  <button class="enc" onclick="vig('enc')">Chiffrer</button>
  <button class="dec" onclick="vig('dec')">Déchiffrer</button>
  <div class="result" id="vig-out"></div>
  <p class="hint" id="vig-hint"></p>
</div>

<div class="box">
  <h2>Casseur — longueur connue</h2>
  <label>Texte chiffré</label>
  <textarea id="break-text" spellcheck="false" placeholder="Collez ici le texte chiffré…"></textarea>
  <label>Longueur de la clé</label>
  <input type="number" id="break-length" value="5" min="1" max="26" style="max-width:8rem">
  <button class="brute" onclick="runBreak()">Casser le chiffrement</button>
  <button class="enc" onclick="loadDemo('break')">Charger la démo</button>
  <div class="key-line" id="break-key" hidden></div>
  <div class="result" id="break-out"></div>
  <p class="hint" id="break-hint"></p>
  <div class="table-wrap" id="break-table-wrap" hidden>
    <table>
      <thead>
        <tr><th>Colonne</th><th>Lettre fréquente</th><th>Décalage</th><th>Clé</th><th>Note</th></tr>
      </thead>
      <tbody id="break-table"></tbody>
    </table>
  </div>
</div>

<div class="box">
  <h2>Bonus — longueur inconnue</h2>
  <label>Texte chiffré</label>
  <textarea id="auto-text" spellcheck="false" placeholder="Collez ici le texte chiffré…"></textarea>
  <label>Longueurs testées (min / max)</label>
  <input type="number" id="auto-min" value="2" min="1" max="26" style="max-width:6rem">
  <input type="number" id="auto-max" value="10" min="1" max="26" style="max-width:6rem">
  <button class="brute" onclick="runAuto()">Trouver la longueur et la clé</button>
  <button class="enc" onclick="loadDemo('auto')">Charger la démo</button>
  <div class="key-line" id="auto-key" hidden></div>
  <div class="result" id="auto-out"></div>
  <p class="hint" id="auto-hint"></p>
  <div class="table-wrap" id="auto-table-wrap" hidden>
    <table>
      <thead>
        <tr><th>Longueur</th><th>Clé candidate</th><th>IC moyen</th><th>Score khi²</th><th>Verdict</th></tr>
      </thead>
      <tbody id="auto-table"></tbody>
    </table>
  </div>
</div>

<script>
async function post(path, data) {
  const r = await fetch(path, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(data) });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || ('Erreur HTTP ' + r.status));
  return d;
}
function show(id, text) { document.getElementById(id).textContent = text; }
function fail(id, message) { const e = document.getElementById(id); e.textContent = message; e.classList.add('error'); }
function clearError(id) { document.getElementById(id).classList.remove('error'); }

async function vig(mode) {
  const text = document.getElementById('vig-text').value;
  const key = document.getElementById('vig-key').value;
  clearError('vig-hint');
  try {
    const d = await post('/api/vigenere', { text, key, mode });
    show('vig-out', d.result);
    show('vig-hint', d.letters + ' lettre(s) traitée(s) · clé effective : ' + d.key_letters);
  } catch (e) { show('vig-out', ''); fail('vig-hint', e.message); }
}

function renderBreak(d) {
  const keyLine = document.getElementById('break-key');
  keyLine.hidden = false;
  keyLine.innerHTML = '<span>Clé trouvée</span>' + d.key;
  show('break-out', d.plaintext);
  show('break-hint', d.length + ' colonne(s) · ' + d.letters + ' lettres');

  const tbody = document.getElementById('break-table');
  tbody.textContent = '';
  d.columns.forEach((c) => {
    const tr = document.createElement('tr');
    const note = c.corrected
      ? 'corrigée : ' + c.frequency_key_letter + ' → ' + c.key_letter + ' (khi²)'
      : '';
    [c.index, c.most_frequent, c.frequency_shift, c.key_letter, note].forEach((v) => {
      const td = document.createElement('td');
      td.textContent = v;
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  });
  document.getElementById('break-table-wrap').hidden = false;
}

async function runBreak() {
  clearError('break-hint');
  try {
    const d = await post('/api/break', {
      text: document.getElementById('break-text').value,
      length: document.getElementById('break-length').value,
    });
    renderBreak(d);
  } catch (e) {
    document.getElementById('break-key').hidden = true;
    document.getElementById('break-table-wrap').hidden = true;
    show('break-out', '');
    fail('break-hint', e.message);
  }
}

function renderAuto(d) {
  const keyLine = document.getElementById('auto-key');
  keyLine.hidden = false;
  keyLine.innerHTML = '<span>Longueur ' + d.best.length + ' · clé trouvée</span>' + d.best.key;
  show('auto-out', d.best.plaintext);
  show('auto-hint', d.letters + ' lettres · longueurs testées de ' + d.min_length + ' à ' + d.max_length);

  const tbody = document.getElementById('auto-table');
  tbody.textContent = '';
  d.candidates.forEach((c) => {
    const tr = document.createElement('tr');
    if (c.chosen) tr.className = 'chosen';
    const verdict = c.chosen ? 'choisie' : (c.ic >= 0.055 ? 'IC élevé' : 'faible');
    [c.length, c.key, c.ic.toFixed(3), c.score.toFixed(1), verdict].forEach((v) => {
      const td = document.createElement('td');
      td.textContent = v;
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  });
  document.getElementById('auto-table-wrap').hidden = false;
}

async function runAuto() {
  clearError('auto-hint');
  try {
    const d = await post('/api/break-auto', {
      text: document.getElementById('auto-text').value,
      min_length: document.getElementById('auto-min').value,
      max_length: document.getElementById('auto-max').value,
    });
    renderAuto(d);
  } catch (e) {
    document.getElementById('auto-key').hidden = true;
    document.getElementById('auto-table-wrap').hidden = true;
    show('auto-out', '');
    fail('auto-hint', e.message);
  }
}

let demoCache = null;
async function loadDemo(target) {
  try {
    if (!demoCache) {
      const r = await fetch('/api/demo');
      demoCache = await r.json();
    }
    if (target === 'break') {
      document.getElementById('break-text').value = demoCache.cipher;
      document.getElementById('break-length').value = demoCache.length;
      runBreak();
    } else {
      document.getElementById('auto-text').value = demoCache.cipher;
      runAuto();
    }
  } catch (e) {
    fail(target === 'break' ? 'break-hint' : 'auto-hint', 'Impossible de charger la démo.');
  }
}
</script>
</body>
</html>"""


@app.route("/")
def index():
    return render_template_string(PAGE)


@app.post("/api/vigenere")
def api_vigenere():
    data = request.get_json(silent=True) or {}
    text = data.get("text", "")
    key = data.get("key", "")
    mode = data.get("mode", "enc")

    if mode not in ("enc", "dec"):
        return _json_error("Mode invalide : utilisez « enc » ou « dec ».")
    if not isinstance(text, str) or not isinstance(key, str):
        return _json_error("Le texte et la clé doivent être des chaînes.")
    if not vigenere.letters_only(key):
        return _json_error("La clé doit contenir au moins une lettre.")

    result = (
        vigenere.vigenere_encrypt(text, key)
        if mode == "enc"
        else vigenere.vigenere_decrypt(text, key)
    )
    normalized = vigenere.normalize(text)

    return jsonify({
        "mode": mode,
        "result": result,
        "normalized": normalized,
        "key_normalized": vigenere.normalize(key),
        "key_letters": vigenere.letters_only(key),
        "trace": vigenere.build_trace(text, key, mode, limit=400),
        "trace_total": len(normalized),
        "letters": len(vigenere.letters_only(text)),
    })


@app.post("/api/break")
def api_break():
    data = request.get_json(silent=True) or {}
    text = data.get("text", "")

    if not isinstance(text, str):
        return _json_error("Le texte chiffré doit être une chaîne.")

    try:
        length = int(data.get("length", 5))
    except (TypeError, ValueError):
        return _json_error("La longueur de clé doit être un entier.")

    if not 1 <= length <= 26:
        return _json_error("La longueur de clé doit être comprise entre 1 et 26.")

    letters = vigenere.letters_only(text)
    if not letters:
        return _json_error("Le texte chiffré doit contenir au moins une lettre.")
    if len(letters) < length:
        return _json_error(
            f"Le texte ne contient que {len(letters)} lettres : "
            f"impossible de former {length} colonnes."
        )

    result = vigenere.break_vigenere(text, length)
    result["letters"] = len(letters)
    return jsonify(result)


@app.post("/api/break-auto")
def api_break_auto():
    data = request.get_json(silent=True) or {}
    text = data.get("text", "")

    if not isinstance(text, str):
        return _json_error("Le texte chiffré doit être une chaîne.")

    try:
        min_length = int(data.get("min_length", 2))
        max_length = int(data.get("max_length", 10))
    except (TypeError, ValueError):
        return _json_error("Les longueurs doivent être des entiers.")

    if not 1 <= min_length <= max_length <= 26:
        return _json_error("Utilisez 1 ≤ longueur min ≤ longueur max ≤ 26.")

    if not vigenere.letters_only(text):
        return _json_error("Le texte chiffré doit contenir au moins une lettre.")

    result = vigenere.break_unknown_length(text, min_length, max_length)

    # On allège la réponse : le tableau de candidats n'a pas besoin du détail
    # des colonnes, seulement des indicateurs de comparaison.
    candidates = [
        {
            "length": candidate["length"],
            "key": candidate["key"],
            "ic": candidate["ic"],
            "score": candidate["score"],
            "chosen": candidate["length"] == result["best"]["length"],
        }
        for candidate in result["candidates"]
    ]

    return jsonify({
        "best": {
            "length": result["best"]["length"],
            "key": result["best"]["key"],
            "plaintext": result["best"]["plaintext"],
            "ic": result["best"]["ic"],
            "score": result["best"]["score"],
        },
        "candidates": candidates,
        "min_length": result["min_length"],
        "max_length": result["max_length"],
        "letters": len(vigenere.letters_only(text)),
    })


@app.get("/api/demo")
def api_demo():
    return jsonify(vigenere.demo_payload())


if __name__ == "__main__":
    if not vigenere.run_tests():
        raise SystemExit("Les tests ont échoué — corriger avant de lancer le serveur.")

    demo = vigenere.demo_payload()
    print("=== Démo ===")
    print(f"  Clé       : {demo['key']}")
    print(f"  Chiffré   : {demo['cipher'][:90]}…")
    print(f"  Déchiffré : {demo['plaintext'][:90]}…")
    print("\n  Interface : http://localhost:5001\n")

    port = int(os.environ.get("PORT", "5001"))
    app.run(debug=True, port=port, use_reloader=False)
