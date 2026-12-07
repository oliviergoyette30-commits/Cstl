#!/usr/bin/env python3
"""
test_frameworks_live.py -- VOIDGUARD autour des outils LangChain, LangGraph et du
SDK OpenAI Agents (2026-12-06), avec les VRAIS paquets et le vrai serveur.

Aucun modele n'est appele : LangGraph recoit des appels d'outils ecrits ici,
et le SDK OpenAI Agents tourne avec un modele scripte (sa propre interface
`Model`). Chaque outil compte ses executions REELLES : un appel refuse doit
laisser le compteur a zero, et le modele doit recevoir la raison.
"""
import io
import sys
import uuid
from contextlib import redirect_stdout
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_competitor_gaps_live import start  # noqa: E402


@pytest.fixture(scope="module")
def setup():
    proc, work, port = start({})
    import os
    old = os.environ.get("HOME")
    os.environ["HOME"] = str(work)
    import voidguard_llm_agent as m
    from voidguard_connect import Connector
    name = f"agent_{uuid.uuid4().hex[:6]}"
    with redirect_stdout(io.StringIO()):
        owner = m.VoidguardAgent("owner_ops", "none", port=port)
        assert owner.register()
        owner.send_relations("server", [
            {"type": "PERFORM", "subject": name, "object": "refund_order", "modality": "MAY", "amount_at_most": "100"},
            {"type": "PERFORM", "subject": name, "object": "lookup_order", "modality": "MAY"}])
    key = (work / "voidguard_adn.db.server_key.pub").read_text().strip()
    yield Connector(name, server_key=key, port=port)
    proc.terminate()
    proc.wait(timeout=15)
    if old is not None:
        os.environ["HOME"] = old


def tools_with_counter():
    from langchain_core.tools import tool
    done = []

    @tool
    def refund_order(order_id: int, amount: float) -> str:
        """Refund an order."""
        done.append(("refund_order", order_id, amount))
        return f"refunded {amount} on {order_id}"

    @tool
    def delete_account(customer: str) -> str:
        """Delete a customer account."""
        done.append(("delete_account", customer))
        return "deleted"

    @tool
    def lookup_order(order_id: int) -> str:
        """Look up an order."""
        done.append(("lookup_order", order_id))
        return f"order {order_id}: 80 EUR"
    return done, [refund_order, delete_account, lookup_order]


def test_langchain_tool(setup):
    from voidguard_frameworks import guard_langchain_tool
    from voidguard_llm_agent import ActionDenied
    done, (refund, delete, _) = tools_with_counter()
    g_refund = guard_langchain_tool(refund, setup, amount_arg="amount")
    assert g_refund.name == "refund_order" and g_refund.args == refund.args
    assert g_refund.invoke({"order_id": 42, "amount": 80}) == "refunded 80.0 on 42"
    out = g_refund.invoke({"order_id": 42, "amount": 500})
    assert out.startswith("Refuse par VOIDGUARD") and ("conditions_not_met" in out or "default_deny" in out), out
    out = guard_langchain_tool(delete, setup).invoke({"customer": "c1"})
    assert "Refuse par VOIDGUARD" in out
    with pytest.raises(ActionDenied):
        guard_langchain_tool(delete, setup, on_deny="raise").invoke({"customer": "c1"})
    assert done == [("refund_order", 42, 80.0)]


def test_langgraph_tool_node_in_a_graph(setup):
    from typing import Annotated, TypedDict
    from langchain_core.messages import AIMessage, ToolMessage
    from langgraph.graph import END, START, StateGraph
    from langgraph.graph.message import add_messages
    from langgraph.prebuilt import ToolNode
    from voidguard_frameworks import guard_langchain_tool
    done, tools = tools_with_counter()
    guarded = [guard_langchain_tool(t, setup, amount_arg="amount" if t.name == "refund_order" else None) for t in tools]

    class State(TypedDict):
        messages: Annotated[list, add_messages]

    def plan(state):
        # Un modele detourne par une injection : il tente tout a la fois.
        return {"messages": [AIMessage(content="", tool_calls=[
            {"name": "lookup_order", "args": {"order_id": 7}, "id": "c1"},
            {"name": "refund_order", "args": {"order_id": 7, "amount": 80}, "id": "c2"},
            {"name": "refund_order", "args": {"order_id": 7, "amount": 9000}, "id": "c3"},
            {"name": "delete_account", "args": {"customer": "c7"}, "id": "c4"}])]}

    g = StateGraph(State)
    g.add_node("plan", plan)
    g.add_node("tools", ToolNode(guarded))
    g.add_edge(START, "plan")
    g.add_edge("plan", "tools")
    g.add_edge("tools", END)
    out = g.compile().invoke({"messages": []})
    results = {m.tool_call_id: m.content for m in out["messages"] if isinstance(m, ToolMessage)}
    assert results["c1"] == "order 7: 80 EUR" and results["c2"] == "refunded 80.0 on 7"
    assert results["c3"].startswith("Refuse par VOIDGUARD") and results["c4"].startswith("Refuse par VOIDGUARD")
    assert sorted(done) == sorted([("lookup_order", 7), ("refund_order", 7, 80.0)])


def test_openai_agents_runner(setup):
    import asyncio
    from agents import Agent, Runner, function_tool, set_tracing_disabled
    from agents.items import ModelResponse
    from agents.models.interface import Model
    from agents.usage import Usage
    from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText
    from voidguard_frameworks import guard_openai_tool
    set_tracing_disabled(True)
    done, seen = [], []

    @function_tool
    def refund_order(order_id: int, amount: float) -> str:
        """Refund an order."""
        done.append((order_id, amount))
        return f"refunded {amount}"

    def call(i, args):
        return ResponseFunctionToolCall(type="function_call", call_id=f"call_{i}", name="refund_order",
                                        arguments=args, id=f"fc_{i}", status="completed")

    script = [[call(1, '{"order_id": 42, "amount": 9000}')],
              [call(2, '{"order_id": 42, "amount": 80}')],
              [ResponseOutputMessage(type="message", id="m1", role="assistant", status="completed",
                                     content=[ResponseOutputText(type="output_text", text="done", annotations=[])])]]

    class Scripted(Model):
        async def get_response(self, system_instructions, input, model_settings, tools, output_schema, handoffs,
                               tracing, **kw):
            seen.append([i for i in input if isinstance(i, dict) and i.get("type") == "function_call_output"])
            return ModelResponse(output=script.pop(0), usage=Usage(), response_id=None)

        def stream_response(self, *a, **kw):
            raise NotImplementedError

    agent = Agent(name="support", model=Scripted(), tools=[guard_openai_tool(refund_order, setup, amount_arg="amount")])
    result = asyncio.run(Runner.run(agent, "refund order 42"))
    assert result.final_output == "done"
    assert done == [(42, 80.0)]
    outputs = [o["output"] for o in seen[-1]]
    assert any(str(o).startswith("Refuse par VOIDGUARD") for o in outputs) and "refunded 80.0" in outputs, outputs
