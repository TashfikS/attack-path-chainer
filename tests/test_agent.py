import socket
import subprocess
import sys
import threading
import time

import httpx
import pytest
import uvicorn

from apc.actions import jwt_crack, jwt_sign
from apc.agent import Agent, ScopeError, relevant_actions
from apc.actions import ACTIONS
from apc.report import write_all


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def serve(app, port):
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        try:
            httpx.get(f"http://127.0.0.1:{port}/", timeout=0.2); return server
        except httpx.HTTPError:
            time.sleep(0.05)
    raise RuntimeError("server did not start")


@pytest.fixture(scope="module")
def lab():
    from lab import billing, gateway
    bport, gport = free_port(), free_port()
    gateway.BILLING_URL = f"http://127.0.0.1:{bport}"
    servers = [serve(billing.app, bport), serve(gateway.app, gport)]
    yield gateway, f"http://127.0.0.1:{gport}"
    for s in servers:
        s.should_exit = True


def test_jwt_crack_roundtrip():
    tok = jwt_sign({"sub": 2}, "sunshine1")
    assert jwt_crack(tok, ["a", "b", "sunshine1"]) == "sunshine1"
    assert jwt_crack(tok, ["nope"]) is None


def test_backward_chaining_marks_relevance():
    rel = relevant_actions(ACTIONS, "goal.internal_secrets")
    assert rel["ssrf_internal"] == 0 and rel["forge_admin"] == 1 and rel["crack_jwt"] == 2
    assert rel["probe_debug"] == 1 and rel["register_login"] == 3   # needed by crack_jwt (2)


def test_scope_guard_refuses_internet_targets():
    with pytest.raises(ScopeError):
        Agent("https://bank.example.com")


def test_full_chain_and_repro(lab, tmp_path):
    _, url = lab
    run = Agent(url, log=lambda *_: None).run()
    assert run.reached
    assert run.path == ["recon_robots", "probe_debug", "read_spec", "register_login", "idor_enum",
                        "crack_jwt", "forge_admin", "ssrf_internal"]
    failed = [s.action for s in run.steps if not s.success]
    assert failed == ["sqli_login_bypass", "default_admin_creds"]          # dead ends tried, then abandoned
    sev = {s.finding.severity for s in run.steps if s.finding}
    assert sev == {"info", "low", "medium", "high", "critical"}
    paths = write_all(run, tmp_path)
    out = subprocess.run([sys.executable, str(paths["repro.py"]), url], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert "FLAG{" in out.stdout and "CHAIN REPRODUCED" in out.stdout
    assert "flowchart LR" in paths["graph.mmd"].read_text()


def test_strong_secret_breaks_the_chain(lab, monkeypatch):
    gateway, url = lab
    monkeypatch.setattr(gateway, "JWT_SECRET", "q8#Lz!long-random-secret-9f2d")
    run = Agent(url, log=lambda *_: None).run()
    assert not run.reached
    crack = next(s for s in run.steps if s.action == "crack_jwt")
    assert not crack.success                      # fixing ONE medium bug kills the whole critical chain
