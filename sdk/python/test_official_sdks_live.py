#!/usr/bin/env python3
"""
test_official_sdks_live.py -- `@guarded` et `A2AGuard` dans les SDK
OFFICIELS (2026-12-05), contre le vrai serveur VOIDGUARD :

  - MCP : le paquet `mcp` (2.x, `MCPServer`), un vrai client stdio du SDK ;
    un outil interdit revient en erreur d'outil et ne s'execute pas ; un
    outil permis s'execute, avec ses arguments lies au jeton ;
  - A2A : le paquet `a2a-sdk` ; l'application ASGI du SDK derriere
    `A2AGuard`, servie par uvicorn ; sans jeton, rien n'arrive a l'agent.

Saute si `mcp`, `a2a-sdk`, `uvicorn` ou target/debug/voidguard_parser manquent :
  pip install mcp a2a-sdk uvicorn httpx
"""
import asyncio
import json
import os
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import uuid
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
BINARY = SDK.parent.parent / "target" / "debug" / "voidguard_parser"
sys.path.insert(0, str(SDK))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture(scope="module")
def server():
    if not BINARY.exists():
        pytest.skip("cargo build --bin voidguard_parser requis")
    work = Path(tempfile.mkdtemp(prefix="voidguard_sdks_"))
    port = free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("VOIDGUARD_")}
    env.update({"VOIDGUARD_PORT": str(port), "VOIDGUARD_REST_PORT": str(free_port()), "VOIDGUARD_KB_VERIFY": "off",
                "VOIDGUARD_POLICY_AUTHORS": "owner_*", "VOIDGUARD_ACTION_DEFAULT": "deny"})
    proc = subprocess.Popen([str(BINARY)], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(240):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            break
        except OSError:
            time.sleep(0.25)
    home = work / "home"
    home.mkdir()
    yield {"work": work, "port": port, "home": home,
           "key": (work / "voidguard_adn.db.server_key.pub").read_text().strip()}
    proc.terminate()
    proc.wait(timeout=15)


def allow(srv, monkeypatch, *rels):
    import io
    from contextlib import redirect_stdout
    monkeypatch.setenv("HOME", str(srv["home"]))
    import voidguard_llm_agent as m
    with redirect_stdout(io.StringIO()):
        owner = m.VoidguardAgent("owner_ops", "none", port=srv["port"])
        assert owner.register()
        r = owner.send_relations("server", list(rels))
    assert not r.is_error, r.raw


MCP_SERVER = textwrap.dedent('''
    import json, os, sys
    sys.path.insert(0, os.environ["VOIDGUARD_SDK"])
    from mcp.server.mcpserver import MCPServer
    from voidguard_connect import guarded
    server = MCPServer("billing")
    LOG = os.environ["RAN_LOG"]

    def ran(*a):
        with open(LOG, "a") as f:
            f.write(json.dumps(a) + "\\n")

    @server.tool()
    @guarded("refund_order", amount_arg="amount")
    def refund_order(order_id: int, amount: float) -> str:
        """Rembourse une commande."""
        ran("refund_order", order_id, amount)
        return f"rembourse {order_id} {amount}"

    @server.tool()
    @guarded()
    def wipe_db() -> str:
        ran("wipe_db")
        return "efface"

    server.run("stdio")
''')


def test_guarded_tools_in_the_official_mcp_sdk(server, monkeypatch, tmp_path):
    mcp = pytest.importorskip("mcp")
    pytest.importorskip("mcp.server.mcpserver")
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client
    agent = f"mcp_{uuid.uuid4().hex[:6]}"
    allow(server, monkeypatch, {"type": "PERFORM", "subject": agent, "object": "refund_order", "modality": "MAY",
                                "amount_at_most": "100"})
    script = tmp_path / "billing_mcp.py"
    script.write_text(MCP_SERVER)
    log = tmp_path / "ran.jsonl"
    log.touch()
    env = {**os.environ, "VOIDGUARD_SDK": str(SDK), "RAN_LOG": str(log), "VOIDGUARD_AGENT": agent,
           "VOIDGUARD_PORT": str(server["port"]), "VOIDGUARD_SERVER_PUBLIC_KEY": server["key"], "HOME": str(server["home"])}

    async def scenario():
        params = StdioServerParameters(command=sys.executable, args=[str(script)], env=env)
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = {t.name: t for t in (await session.list_tools()).tools}
                # La signature conservee donne le meme schema d'arguments.
                assert set(tools["refund_order"].input_schema["properties"]) == {"order_id", "amount"}
                ok = await session.call_tool("refund_order", {"order_id": 42, "amount": 80})
                over = await session.call_tool("refund_order", {"order_id": 43, "amount": 500})
                wipe = await session.call_tool("wipe_db", {})
                return ok, over, wipe
    ok, over, wipe = asyncio.run(scenario())
    assert not ok.is_error and "rembourse 42 80" in ok.content[0].text, ok
    assert over.is_error and "conditions_not_met" in over.content[0].text, over
    assert wipe.is_error and "default_deny" in wipe.content[0].text, wipe
    assert [json.loads(x) for x in log.read_text().splitlines()] == [["refund_order", 42, 80.0]]


class EchoExecutor:
    """Agent A2A minimal : repond « recu » ; compte ce qu'il recoit."""
    received = []

    async def execute(self, context, event_queue):
        from a2a.helpers import new_text_message
        EchoExecutor.received.append(context.get_user_input())
        await event_queue.enqueue_event(new_text_message("recu"))

    async def cancel(self, context, event_queue):
        raise NotImplementedError


def a2a_app():
    """L'application ASGI du SDK officiel a2a-sdk."""
    from a2a.server.request_handlers import DefaultRequestHandler
    from a2a.server.tasks import InMemoryTaskStore
    from a2a.types import AgentCapabilities, AgentCard, AgentInterface, AgentSkill
    from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
    from starlette.applications import Starlette
    card = AgentCard(name="billing", description="billing", version="1",
                     supported_interfaces=[AgentInterface(url="http://127.0.0.1/a2a", protocol_binding="JSONRPC")],
                     capabilities=AgentCapabilities(), default_input_modes=["text"], default_output_modes=["text"],
                     skills=[AgentSkill(id="pay", name="pay", description="pay", tags=["pay"])])
    handler = DefaultRequestHandler(agent_executor=EchoExecutor(), task_store=InMemoryTaskStore(), agent_card=card)
    return Starlette(routes=[*create_agent_card_routes(card), *create_jsonrpc_routes(handler, rpc_url="/a2a")])


def test_a2a_guard_in_front_of_the_official_a2a_sdk(server, monkeypatch):
    pytest.importorskip("a2a")
    uvicorn = pytest.importorskip("uvicorn")
    try:
        app = a2a_app()
    except (ImportError, TypeError, AttributeError) as e:
        pytest.skip(f"API a2a-sdk inattendue : {e}")
    import voidguard_a2a
    import voidguard_llm_agent as m
    from voidguard_connect import A2AGuard
    guarded = A2AGuard(app, name="billing", server_key=server["key"], replay_db="none")
    port = free_port()
    srv = uvicorn.Server(uvicorn.Config(guarded, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    try:
        caller = f"bot_{uuid.uuid4().hex[:6]}"
        allow(server, monkeypatch, {"type": "PERFORM", "subject": caller, "object": "a2a.billing.SendMessage",
                                    "modality": "MAY"})
        import io
        from contextlib import redirect_stdout
        with redirect_stdout(io.StringIO()):
            bot = m.VoidguardAgent(caller, "none", port=server["port"])
            assert bot.register()
        url = f"http://127.0.0.1:{port}/a2a"
        params = {"message": {"messageId": uuid.uuid4().hex, "role": "ROLE_USER",
                              "parts": [{"text": "paie la facture 1182"}]}}
        EchoExecutor.received.clear()
        status, _, body = voidguard_a2a.call(bot, url, "billing", "SendMessage", params)
        assert status == 200, body
        assert "recu" in body.decode(), body
        assert EchoExecutor.received == ["paie la facture 1182"]
        # Sans jeton : 401, l'agent ne recoit rien.
        import urllib.request
        req = urllib.request.Request(url, method="POST", headers={"Content-Type": "application/json"},
                                     data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "SendMessage",
                                                      "params": params}).encode())
        try:
            urllib.request.urlopen(req, timeout=10)
            raise AssertionError("appel sans jeton accepte")
        except urllib.error.HTTPError as e:
            assert e.code == 401
        # Une methode non permise : refusee avant d'arriver a l'agent.
        with pytest.raises(m.ActionDenied):
            voidguard_a2a.call(bot, url, "billing", "CancelTask", {"id": "t1"})
        assert EchoExecutor.received == ["paie la facture 1182"]
    finally:
        srv.should_exit = True
        t.join(timeout=10)
