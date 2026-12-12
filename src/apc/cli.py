"""apc — run the attack-path agent against YOUR local lab.

  apc run http://127.0.0.1:8080 --out reports/
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .agent import Agent, ScopeError
from .report import write_all


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="apc", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("target")
    r.add_argument("--out", type=Path, default=Path("reports"))
    r.add_argument("--allow-host", action="append", default=[], help="extra in-scope hostname you own")
    a = p.parse_args(argv)
    try:
        agent = Agent(a.target, allow_hosts=set(a.allow_host))
    except ScopeError as e:
        print(f"refusing: {e}", file=sys.stderr)
        return 2
    print(f"attack-path-chainer → {a.target}\n  goal: {agent.goal}\n")
    run = agent.run()
    paths = write_all(run, a.out)
    print(f"\n{'GOAL REACHED' if run.reached else 'goal NOT reached'} in {len(run.steps)} steps")
    if run.reached:
        print("chain: " + " → ".join(run.path))
    for name, path in paths.items():
        print(f"  wrote {path}")
    return 0 if run.reached else 1


if __name__ == "__main__":
    sys.exit(main())
