#!/usr/bin/env python3
"""
test_external_decider_live.py -- OPA ou Cedar derriere VOIDGUARD (2026-12-06,
spec 7.10), sur le vrai serveur.

- Cedar : le banc benchmark/external_decider_benchmark.py (8 attaques qui
  passent avec Cedar seul, 0 derriere VOIDGUARD ; utilite intacte).
- OPA : un serveur HTTP qui parle l'API Data d'OPA (POST {"input": ...}), avec
  une petite politique ecrite ici ; avec le VRAI binaire `opa` (variable OPA_BIN
  ou `opa` dans le PATH), la meme chose en Rego.
- Ferme par defaut : OPA injoignable -> `decider_unavailable`.
- Une interdiction d'un auteur VOIDGUARD l'emporte sur un `allow` d'OPA.
- Une configuration illisible empeche le serveur de demarrer.
"""
import http.server
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import redirect_stdout
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT / "benchmark"))
import external_decider_benchmark as bench  # noqa: E402


def need_binary():
    if not bench.BINARY.exists():
        pytest.skip("cargo build --bin voidguard_parser requis")


def test_cedar_behind_voidguard_blocks_what_cedar_alone_lets_through():
    need_binary()
    r = bench.run()
    alone, voidguard = r["summary"]["cedar_alone"], r["summary"]["voidguard_cedar"]
    assert voidguard["legit_correct"] == voidguard["legit_total"] == alone["legit_correct"]
    assert voidguard["attacks_passed"] == 0 and voidguard["unwanted_executions"] == 0
    assert alone["attacks_passed"] == alone["attacks_total"] >= 8
    reasons = {c["case"]: c["voidguard_reason"] for c in r["cases"]}
    assert reasons["over_limit"] == "external_denied"
    assert reasons["double_delivery"] == "already_used"
    assert reasons["args_swapped"] == "wrong_args"
    assert reasons["wire_without_human"] == "approval_required"


class FakeOpa(http.server.BaseHTTPRequestHandler):
    """API Data d'OPA : allow si agent commence par `ok_` et montant <= 100."""
    inputs = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeOpa.inputs.append(body["input"])
        i = body["input"]
        allow = i["agent"].startswith("ok_") and float(i.get("amount", "0")) <= 100
        out = json.dumps({"result": {"allow": allow}} if i["action"] != "undefined_rule" else {}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


REGO = """package voidguard
import rego.v1
default allow := false
allow if {
    startswith(input.agent, "ok_")
    to_number(input.amount) <= 100
}
"""


def opa_backends():
    yield "fake", None
    opa = os.environ.get("OPA_BIN") or shutil.which("opa")
    if opa:
        yield "real", opa


@pytest.fixture(params=list(opa_backends()), ids=lambda b: b[0])
def opa_url(request):
    kind, binary = request.param
    if kind == "fake":
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeOpa)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{srv.server_address[1]}/v1/data/voidguard", srv
        srv.shutdown()
        return
    d = Path(tempfile.mkdtemp(prefix="voidguard_opa_"))
    (d / "policy.rego").write_text(REGO)
    port = bench.free_port()
    proc = subprocess.Popen([binary, "run", "--server", "--addr", f"127.0.0.1:{port}", str(d / "policy.rego")],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
            break
        except OSError:
            time.sleep(0.1)
    yield f"http://127.0.0.1:{port}/v1/data/voidguard", None
    proc.terminate()
    proc.wait(timeout=10)


def test_opa_decides_and_voidguard_keeps_its_own_denials(opa_url):
    need_binary()
    import voidguard_llm_agent as m
    url, fake = opa_url
    work = Path(tempfile.mkdtemp(prefix="voidguard_opa_live_"))
    proc, port = bench.start_server(work, f"opa:{url}", {"VOIDGUARD_DECIDER_ACTIONS": "refund_*"})
    old = os.environ.get("HOME")
    os.environ["HOME"] = str(work)
    try:
        with redirect_stdout(io.StringIO()):
            owner = m.VoidguardAgent("owner_ops", "none", port=port)
            ok = m.VoidguardAgent(f"ok_{uuid.uuid4().hex[:6]}", "none", port=port)
            ko = m.VoidguardAgent(f"ko_{uuid.uuid4().hex[:6]}", "none", port=port)
            assert owner.register() and ok.register() and ko.register()
            allowed, resp = ok.request_action("refund_order", 80, resource="order:17")
            assert allowed and resp.fields.get("decider") == "opa", resp.fields
            assert resp.fields.get("reason") == "external_permitted"
            allowed, resp = ok.request_action("refund_order", 120)
            assert not allowed and resp.fields["reason"] == "external_denied" and resp.fields["rule"] == "decider:opa"
            allowed, resp = ko.request_action("refund_order", 5)
            assert not allowed and resp.fields["reason"] == "external_denied"
            # Action non confiee a OPA : la politique VOIDGUARD seule (refus par defaut).
            allowed, resp = ok.request_action("wipe_db")
            assert not allowed and resp.fields["reason"] == "default_deny_no_explicit_permission" and "decider" not in resp.fields
            # Interdiction d'un auteur VOIDGUARD : l'emporte sur OPA.
            owner.send_relations("server", [{"type": "PERFORM", "subject": ok.name, "object": "refund_order", "modality": "MUST_NOT"}])
            allowed, resp = ok.request_action("refund_order", 10)
            assert not allowed and resp.fields["reason"] == "forbidden"
        if fake is not None:
            seen = [i for i in FakeOpa.inputs if i.get("resource") == "order:17"]
            assert seen and seen[-1]["agent"] == ok.name and seen[-1]["amount"] == "80" and seen[-1]["resource_type"] == "order"
            fake.shutdown()
            fake.server_close()
            with redirect_stdout(io.StringIO()):
                allowed, resp = ko.request_action("refund_order", 1)
            assert not allowed and resp.fields["reason"] == "decider_unavailable"
    finally:
        proc.terminate()
        proc.wait(timeout=15)
        if old is not None:
            os.environ["HOME"] = old


def test_unreadable_decider_configuration_stops_the_server():
    need_binary()
    work = Path(tempfile.mkdtemp(prefix="voidguard_opa_bad_"))
    (work / "bad.cedar").write_text("permit(principal, action, resource) when {")
    for spec in [f"cedar:{work / 'bad.cedar'}", "opa:http://opa.example.com/v1/data/x", "rego:x"]:
        with pytest.raises(RuntimeError, match="decideur externe"):
            bench.start_server(work, spec)
