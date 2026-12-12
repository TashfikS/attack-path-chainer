"""Outputs: Mermaid attack graph, standalone HTML viewer, JSON, and a deterministic repro script."""
from __future__ import annotations

import json
from pathlib import Path

from .agent import Run

SEV_COLOR = {"critical": "#b00020", "high": "#e65100", "medium": "#f9a825", "low": "#1565c0", "info": "#607d8b"}


def mermaid(run: Run) -> str:
    g = run.graph
    ids = {n: f"n{i}" for i, n in enumerate(g.nodes)}
    on_path = set(run.path)
    lines = ["flowchart LR"]
    for n, d in g.nodes(data=True):
        if d.get("kind") == "action":
            label = n + (f"<br/><b>{d['severity'].upper()}</b>: {d['finding']}" if d.get("finding") else "")
            lines.append(f'  {ids[n]}["{label}"]')
            if not d.get("success"):
                lines.append(f"  style {ids[n]} fill:#eee,stroke:#999,stroke-dasharray:4,color:#999")
            elif n in on_path:
                color = SEV_COLOR.get(d.get("severity") or "info")
                lines.append(f"  style {ids[n]} fill:#fff,stroke:{color},stroke-width:3px")
        else:
            lines.append(f'  {ids[n]}(["{n}"])')
            if n == run.goal:
                lines.append(f"  style {ids[n]} fill:#b00020,color:#fff")
    for a, b in g.edges:
        lines.append(f"  {ids[a]} --> {ids[b]}")
    return "\n".join(lines)


def html(run: Run) -> str:
    rows = "".join(
        f"<tr><td>{s.n}</td><td>{'✅' if s.success else '❌'}</td><td><code>{s.action}</code></td>"
        f"<td>{(s.finding.severity.upper() + ': ' + s.finding.title) if s.finding else ''}</td>"
        f"<td>{(s.finding.evidence if s.finding else s.note)}</td></tr>" for s in run.steps)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Attack path — {run.target}</title>
<style>body{{font:14px system-ui;margin:2rem;max-width:1200px}}td,th{{border-bottom:1px solid #ddd;padding:6px;text-align:left}}
table{{border-collapse:collapse;width:100%}}code{{background:#f4f4f4;padding:1px 4px}}</style></head><body>
<h1>Attack path: {'GOAL REACHED' if run.reached else 'goal not reached'}</h1>
<p>Target <code>{run.target}</code> · chain: <b>{' → '.join(run.path) or '—'}</b></p>
<pre class="mermaid">{mermaid(run)}</pre>
<h2>Agent trace</h2><table><tr><th>#</th><th></th><th>action</th><th>finding</th><th>evidence</th></tr>{rows}</table>
<script type="module">import mermaid from "https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs";mermaid.initialize({{startOnLoad:true}});</script>
</body></html>"""


def to_json(run: Run) -> str:
    return json.dumps({
        "target": run.target, "goal": run.goal, "reached": run.reached, "chain": run.path,
        "steps": [{"n": s.n, "action": s.action, "success": s.success, "new_facts": s.new_facts, "note": s.note,
                   "ms": round(s.ms, 1),
                   "finding": s.finding.__dict__ if s.finding else None} for s in run.steps],
    }, indent=2)


REPRO_HEADER = '''#!/usr/bin/env python3
"""Deterministic reproduction of the attack chain found by attack-path-chainer.
Chain: {chain}
Usage: python repro.py [BASE_URL]   (default {target})   -- authorised lab use only
"""
import base64, hashlib, hmac, json, sys

import httpx

def b64(d): return base64.urlsafe_b64encode(d).rstrip(b"=").decode()
def unb64(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def bearer(t): return {{"Authorization": f"Bearer {{t}}"}}
def jwt_sign(claims, secret):
    h = b64(json.dumps({{"alg": "HS256", "typ": "JWT"}}).encode()); p = b64(json.dumps(claims).encode())
    return f"{{h}}.{{p}}.{{b64(hmac.new(secret.encode(), f'{{h}}.{{p}}'.encode(), hashlib.sha256).digest())}}"

facts = {{}}
c = httpx.Client(base_url=sys.argv[1] if len(sys.argv) > 1 else "{target}", timeout=10)
'''


def repro_script(run: Run) -> str:
    by_name = {s.action: s for s in run.steps if s.success}
    parts = [REPRO_HEADER.format(chain=" -> ".join(run.path), target=run.target)]
    for name in run.path:
        parts.append(f"\n# --- {name}" + (f": {by_name[name].finding.title}" if by_name[name].finding else ""))
        parts.extend(by_name[name].snippet)
        parts.append(f'print("[ok] {name}")')
    parts.append('\nprint("CHAIN REPRODUCED")\n')
    return "\n".join(parts)


def write_all(run: Run, out: Path) -> dict[str, Path]:
    out.mkdir(parents=True, exist_ok=True)
    files = {"graph.mmd": mermaid(run), "report.html": html(run), "run.json": to_json(run)}
    if run.reached:
        files["repro.py"] = repro_script(run)
    paths = {}
    for name, content in files.items():
        (out / name).write_text(content)
        paths[name] = out / name
    return paths
