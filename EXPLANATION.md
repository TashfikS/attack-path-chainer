# Multi-Step Attack Path Chainer (Agentic Pentester)

## The problem (in one line)
Scanners list bugs one by one ("low", "medium") — but real attackers **combine** small bugs into one big break-in, and nobody sees that chain.

## The idea (in one line)
A robot pentester that knows small attack moves, **plans** how to combine them to reach a goal, runs them against a test lab, and prints the exact chain + a script that repeats it.

```
robots.txt (INFO) → debug page (LOW) → normal login → IDOR (MEDIUM) → crack JWT (HIGH) → forge admin (HIGH) → SSRF (CRITICAL)
                                                                                                    └─> internal billing secrets 🏴
```

---

## Words you need to know

| Word | Simple meaning |
|---|---|
| **Pentest** | Hacking your own system (with permission) to find holes first. |
| **Fact** | Something the agent has learned, e.g. `ep.login = /api/login` or `jwt.secret = sunshine1`. |
| **Action** | One attack move. It **needs** some facts and **produces** new facts. |
| **Planning (backward chaining)** | Start from the goal and ask "what do I need for this?" again and again. |
| **IDOR** | You can read someone else's data just by changing an ID in the URL. |
| **JWT** | A login token. If its secret is weak, you can make your own fake token. |
| **SSRF** | Making the server fetch a URL for you — even internal URLs you can't reach. |
| **Attack graph** | A picture of facts and actions with arrows. |

---

## How it works

### The lab (deliberately vulnerable, local only)
`lab/docker-compose.yml` starts 2 services:
```
gateway  (127.0.0.1:8080, public)   — 5 small bugs planted, see lab/gateway.py
billing  (internal network only)    — holds secrets, NOT reachable from your computer
```

### Step 1 — Every attack move declares needs → produces
`src/apc/actions.py`
```python
Action("crack_jwt",     requires=("creds.user_jwt", "jwt.alg"),      provides=("jwt.secret",),      cost=3, fn=crack_jwt)
Action("forge_admin",   requires=("jwt.secret", "admin.user_id"),     provides=("creds.admin_jwt",), cost=2, fn=forge_admin)
Action("ssrf_internal", requires=("creds.admin_jwt", "ep.admin_fetch", "internal.billing"),
                        provides=("goal.internal_secrets",), cost=2, fn=ssrf_internal)
```

### Step 2 — Plan backwards from the goal
`relevant_actions()` in `src/apc/agent.py`
```
goal.internal_secrets  ← ssrf_internal (needs creds.admin_jwt …)
creds.admin_jwt        ← forge_admin  OR  sqli_login_bypass  OR  default_admin_creds
jwt.secret             ← crack_jwt (needs creds.user_jwt) ← register_login ...
```

### Step 3 — The agent loop (observe → pick → act → learn)
```python
while goal not in facts:
    ready = [a for a in actions if all(r in facts for r in a.requires) and a not tried]
    action = cheapest(ready)           # cheap guesses first (SQLi, admin/admin)
    result = action.run(http, facts)   # real HTTP requests to the lab
    if result.success: facts.update(result.facts)   # learn
    graph.add(action, result)          # draw it
```
If a move fails (SQL injection doesn't work), the agent just tries the next one. That is **re-planning**.

### Step 4 — Real moves (examples)
```python
# crack_jwt: try 113 common words offline as the token's secret
for w in words:
    if hmac(w, header.payload) == signature: return w            # -> "sunshine1"

# forge_admin: make our own admin token, check the server believes it
tok = jwt_sign({"sub": 1, "role": "admin"}, "sunshine1")
c.get("/api/me", headers=bearer(tok)).json()["role"] == "admin"   # ✓
```

### Run it
```bash
cd lab && docker compose -p apc-lab up -d --build && cd ..
uv run apc run http://127.0.0.1:8080 --out reports/
```

### Output (real)
```
   1. ✓ recon_robots         [INFO] robots.txt reveals hidden paths
   2. ✓ read_spec
   3. ✓ probe_debug          [LOW] Exposed debug endpoint leaks internal topology
   4. ✗ sqli_login_bypass    — login returned 401: not injectable
   5. ✗ default_admin_creds  — no default credentials accepted
   6. ✓ register_login
   7. ✓ idor_enum            [MEDIUM] IDOR: any user can read any profile
   8. ✓ crack_jwt            [HIGH] JWT signed with a dictionary word
   9. ✓ forge_admin          [HIGH] Privilege escalation via forged JWT
  10. ✓ ssrf_internal        [CRITICAL] SSRF to internal billing service

GOAL REACHED in 10 steps
  wrote reports/graph.mmd  reports/report.html  reports/run.json  reports/repro.py
```

### The deterministic repro script
`reports/repro.py` contains only the moves on the winning path, as plain `httpx` code:
```bash
uv run python reports/repro.py
```
```
[ok] recon_robots ... [ok] forge_admin
LOOT: {'stripe_live_key': 'sk_live_LAB_ONLY_...', 'flag': 'FLAG{chained-low-sev-bugs-to-internal-secrets}'}
CHAIN REPRODUCED
```
A developer can run this after a fix to **prove** the chain is broken.

### Attack graph
`reports/report.html` draws `graph.mmd`: failed moves are grey dashed boxes, winning moves are outlined in their severity colour, the goal is red.

### Safety
```python
check_scope(url)   # only localhost / 127.0.0.1 / the lab hostname, otherwise "refusing"
```
```
$ apc run https://example.com
refusing: 'example.com' is not an authorised lab target
```

---

## Why it's interesting (interview talking points)
- **Planning:** goal-directed backward chaining + a re-planning loop, not a fixed script.
- **Graph modelling:** NetworkX graph → topological sort gives the minimal winning chain.
- **Deterministic verification:** every finding is proven by a re-runnable script, no "maybe" alerts.
- **Insight from the tests:** making only the JWT secret strong (a *medium* fix) breaks the whole *critical* chain.

## Tech stack
Python · httpx · NetworkX · FastAPI (lab) · Docker Compose (internal network) · Mermaid · Pytest (5 tests)
