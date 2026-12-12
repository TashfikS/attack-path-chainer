# attack-path-chainer

[![ci](https://github.com/TashfikS/attack-path-chainer/actions/workflows/ci.yml/badge.svg)](https://github.com/TashfikS/attack-path-chainer/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

An agentic pentester for a **local, deliberately vulnerable lab**. Scanners report bugs one at a time and rate each on
its own ("low", "medium"). Real attackers **chain** them. This agent plans like an attacker: it works backwards from a
goal, runs the cheapest action that moves it forward, learns from what each step reveals, re-plans when something
fails, and outputs the verified chain as an attack graph plus a standalone script that replays it.

## Demo: INFO + LOW + MEDIUM → CRITICAL in 8 steps

```bash
uv sync
cd lab && docker compose -p apc-lab up -d --build && cd ..     # gateway on 127.0.0.1:8080; billing is internal-only
uv run apc run http://127.0.0.1:8080 --out reports/
uv run python reports/repro.py                                  # replays the chain on its own
cd lab && docker compose -p apc-lab down
```

The goal is the secrets of an internal billing service that has no published port. The agent's path from a real run
(`reports/run.json`):

| # | Action | Result | Severity | Evidence |
|---|---|---|---|---|
| 1 | recon_robots | ✅ | INFO | `robots.txt` lists `/debug/config`, `/api/spec` |
| 2 | read_spec | ✅ | | API spec reveals register, login, users and admin-fetch endpoints |
| 3 | probe_debug | ✅ | LOW | debug page leaks `billing: http://billing:9000` and `jwt.alg=HS256` |
| 4 | sqli_login_bypass | ❌ | | login returned 401: not injectable, so it re-plans |
| 5 | default_admin_creds | ❌ | | no default credentials accepted, so it re-plans |
| 6 | register_login | ✅ | | ordinary user account and JWT |
| 7 | idor_enum | ✅ | MEDIUM | user 3 can read profiles 1 and 2; admin is id 1 |
| 8 | crack_jwt | ✅ | HIGH | HS256 secret is a dictionary word, cracked offline in ≤113 guesses |
| 9 | forge_admin | ✅ | HIGH | `/api/me` accepts a forged `{"role": "admin"}` token |
| 10 | ssrf_internal | ✅ | **CRITICAL** | admin URL fetcher reaches `http://billing:9000/internal/secrets` |

Ten actions in about 90 ms of HTTP time, two dead ends, and a CRITICAL outcome assembled from findings that would each be
triaged as minor. The graph the agent produces (`reports/graph.mmd`, simplified here):

```mermaid
flowchart LR
  T([target]) --> A["recon_robots<br/><b>INFO</b>"]
  A --> B["probe_debug<br/><b>LOW</b>"]
  A --> C[read_spec]
  C --> D[register_login]
  C -.-> X1["sqli_login_bypass ✗"]
  C -.-> X2["default_admin_creds ✗"]
  D --> E["idor_enum<br/><b>MEDIUM</b>"]
  D --> F["crack_jwt<br/><b>HIGH</b>"]
  B --> F
  E --> G["forge_admin<br/><b>HIGH</b>"]
  F --> G
  G --> H["ssrf_internal<br/><b>CRITICAL</b>"]
  B --> H
  C --> H
  H --> Z([internal billing secrets])
  style H fill:#fdd,stroke:#b00020
  style Z fill:#b00020,color:#fff
  style X1 fill:#eee,stroke:#999,color:#999
  style X2 fill:#eee,stroke:#999,color:#999
```

Each run writes four files to `reports/`: `graph.mmd` (Mermaid), `report.html` (graph, steps and findings), `run.json`
(the full trace) and `repro.py`, a dependency-light script that replays only the winning chain. It's useful as a
regression test after a fix.

**The fix matters:** with a strong JWT secret, `crack_jwt` fails and **the whole CRITICAL chain collapses**. A test
checks this. Fixing one "medium" issue breaks the critical path, which is the prioritization insight that one-by-one
scanner ratings miss.

## How it works

Every action declares the facts it **requires** and the facts it **provides**, and has a **cost**:

```python
Action("crack_jwt",   requires=("creds.user_jwt", "jwt.alg"),      provides=("jwt.secret",),      cost=3)
Action("forge_admin", requires=("jwt.secret", "admin.user_id"),    provides=("creds.admin_jwt",), cost=2)
Action("ssrf_internal", requires=("creds.admin_jwt", "ep.admin_fetch", "internal.billing"),
                        provides=("goal.internal_secrets",),       cost=2)
```

1. **Backward chaining.** Before acting, the agent walks back from the goal through `provides` → `requires` to find
   which actions matter and how far each is from the goal. Irrelevant actions are never run.
2. **Pick.** Of the actions whose requirements are all known facts, it runs the cheapest one, breaking ties by closeness
   to the goal.
3. **Learn.** A successful action adds facts (endpoints, tokens, IDs, secrets) and possibly a finding with evidence.
   A failed one is recorded and the agent moves to the next candidate. Several routes to the same fact
   (`sqli_login_bypass`, `default_admin_creds`, `forge_admin` all provide `creds.admin_jwt`) give it alternatives.
4. **Report.** The fact/action graph is kept in `networkx`. The winning chain is extracted from it and turned into the
   graph, HTML report and replay script.

## Safety and scope

- **Scope guard:** the agent refuses any target that isn't `localhost`, `127.0.0.1`, `::1` or `gateway`, unless you
  pass `--allow-host` for a host you own. A test checks that internet targets are refused.
- `lab/` is **intentionally insecure**. Only the gateway is published, on 127.0.0.1, and billing sits on an
  `internal: true` network. Never deploy it.
- For authorized testing and learning only.

## Tests

```bash
uv run pytest -q     # 5 tests; the lab runs in-process, no Docker needed
```

They cover JWT crack and forge round-trips, backward-chaining relevance, the scope guard, a full end-to-end chain
followed by running the generated `repro.py`, and the strong-secret case where the chain must fail.

## Limitations

- The action library is hand-written for this lab's bug classes (robots/debug leaks, IDOR, weak HS256 JWT, SSRF, SQLi
  login, default creds). New targets need new actions.
- The planner is a greedy cost-ordered search with backward relevance, not a full planner (no PDDL/A* over plans).
- One goal per run.

## Layout

```text
src/apc/
  actions.py    the action library: requires / provides / cost + HTTP implementation, JWT crack/forge
  agent.py      scope guard, backward chaining, plan-act-learn loop, attack graph
  report.py     Mermaid graph, HTML report, JSON trace, repro.py generator
  cli.py        `apc run <target>`
lab/            gateway (public) + billing (internal) FastAPI services, docker-compose
reports/        output of a real run
```

A beginner-friendly walkthrough is in [EXPLANATION.md](EXPLANATION.md). Licensed under MIT.
