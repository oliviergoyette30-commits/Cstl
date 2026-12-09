# Amthego quickstart: put one risky action under control

Pick the case that matches how your agent acts today. Each one takes a few
minutes. All of them share step 1.

## 1. Start the server and write a rule (once)

```bash
git clone https://github.com/oliviergoyette30-commits/amthego && cd amthego
docker compose up -d
docker compose exec amthe amthe demo        # "Tout est conforme : 7/7."
docker compose exec amthe amthe status      # prints the server's public key
```

No Docker? Take `amthe_parser` for Linux, macOS or Windows from the
[latest release](https://github.com/oliviergoyette30-commits/amthego/releases),
then `pip install amthego`, `amthe init` and `amthe serve`.

Write the rules in `policy.amthe`, one per line, and publish them:

```
agent_support MAY refund_order <=100
agent_support MUST_NOT refund_order >100 "above 100: a human decides"
```

```bash
docker compose exec -T amthe amthe policy apply - < policy.amthe
docker compose exec amthe amthe agent add agent_support
```

An action with no rule is refused (`amthe serve` and `compose.yaml` start
in deny-by-default mode).

Keep the server's public key (`amthe_adn.db.server_key.pub`, printed by
`amthe status`): every system that executes an action trusts that key, and
only that key.

## 2. Pick your case

The important part, whatever the case: **the guard must be the only way
to the privilege.** Remove the agent's direct access to the database, the
API key or the tool, so going through the guard is the only path.
`amthe doctor`, run as the agent, looks for the paths you missed.

### A. Your own service (HTTP)

The agent, one line:

```python
bot.send_call(url, "refund_order", {"order_id": 42, "amount": 80}, amount_arg="amount")
```

The service, one line inside its handler:

```python
guard = AmtheGuard.load("amthe_adn.db.server_key.pub")
guard.execute(request.headers, request.get_data(), "refund_order", do_refund, amount_arg="amount")
```

`execute` raises `Unauthorized` (answer 403) and runs nothing unless the
token is signed by the server, for this action, this amount and these exact
arguments, proven with the agent's own key, in its time window, and never
used before. TypeScript: `bot.sendCall(...)` and `guard.execute(...)`, the
same way. Live test: `sdk/python/test_signed_call_live.py`.

### B. Tools of an MCP server you did not write

Put the proxy in front of it, in your MCP client's configuration:

```json
{"mcpServers": {"files": {"command": "amthe-mcp-proxy",
   "args": ["--server-key", "/path/amthe_adn.db.server_key.pub", "--",
            "npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
   "env": {"AMTHE_AGENT": "agent_files", "AMTHE_PORT": "5050"}}}}
```

Each `tools/call` asks the server first, with the tool name as the action.
A refused call never reaches the MCP server; the model reads the reason.
Optional: `--amount-arg amount`, `--config amthe.yaml` for argument bounds,
`--injection mark`, `--redact-secrets`.

### C. Your own MCP server or A2A agent

One decorator per tool, or one middleware:

```python
from amthe_connect import guarded, A2AGuard

@mcp.tool()
@guarded("refund_order", amount_arg="amount")
def refund_order(order_id: int, amount: float) -> str: ...

app = A2AGuard(app, name="billing")
```

Set `AMTHE_AGENT` and `AMTHE_SERVER_PUBLIC_KEY`. Without the key, nothing
starts.

### D. An A2A agent you did not write

```bash
amthe-a2a-proxy --listen 127.0.0.1:9100 --upstream http://127.0.0.1:9000/a2a \
    --name billing --server-key amthe_adn.db.server_key.pub
```

Callers use `amthe_a2a.call(agent, url, "billing", "SendMessage", params)`;
each call carries its own token, bound to its exact `params`.

### E. SQL, a shell command or an HTTP API

`amthe-gate` alone holds the database password, the command or the API
key, and runs only named operations:

```json
{"databases": {"billing": {"driver": "sqlite", "path": "billing.db"}},
 "operations": {"refund_order": {"type": "sql", "db": "billing", "amount_param": "amount",
   "sql": "UPDATE orders SET refunded = :amount WHERE id = :order_id",
   "params": {"order_id": "int", "amount": "num"}}}}
```

```bash
amthe-gate --config gate.json --server-key amthe_adn.db.server_key.pub --listen 127.0.0.1:9300
```

The agent: `amthe_gate.call(bot, "http://127.0.0.1:9300", "refund_order",
{"order_id": 42, "amount": 80}, amount=80)`.

### F. LangChain, LangGraph or the OpenAI Agents SDK

```python
from amthe_connect import Connector
from amthe_frameworks import guard_langchain_tool, guard_openai_tool
c = Connector("agent_support")
tools = [guard_langchain_tool(t, c, amount_arg="amount") for t in tools]
```

## 3. Then

- Human approval for some actions: `AMTHE_APPROVAL_ACTIONS="refund_*"`,
  `AMTHE_APPROVERS="human_*"`, and `amthe approve`.
- Emergency stop: `amthe stop all`.
- A stolen key: `amthe revoke agent_support`.
- Everything else, with the tests behind each claim: [`AGENTS.md`](../AGENTS.md).
- A two-to-four-week trial on one real action: [`PILOT.md`](PILOT.md).
