# amthego — client Python d'Amthego, sur le protocole Amthe

<!-- mcp-name: io.github.oliviergoyette30-commits/amthego -->

Contrôle des agents IA : un agent demande l'autorisation **avant** d'agir,
reçoit un jeton signé par le serveur, et le système qui exécute vérifie ce
jeton lui-même. Politique, plafonds de montant, audit infalsifiable.

Le paquet s'appelle `amthego`, comme le paquet TypeScript ; les commandes
et les modules gardent le nom du protocole, `amthe`.

```bash
pip install amthego          # ou, depuis le depot : pip install ./sdk/python
pip install 'amthego[yaml]'  # pour les politiques en YAML (amthe.yaml)
amthe demo --binary <chemin>/amthe_parser    # la demonstration, ~2 s
```

La démonstration a besoin du serveur, le binaire `amthe_parser` : `pip`
ne l'installe pas. Prenez-le dans la release GitHub (Linux, macOS, Windows :
https://github.com/oliviergoyette30-commits/amthego/releases), ou compilez-le
(`cargo build --release --bin amthe_parser`), ou utilisez Docker
(`docker compose up -d` dans le dépôt). Il se trouve aussi par
`AMTHE_BINARY` ou le `PATH`.

Depuis 0.2.0, toutes les gardes sont **fermées par défaut** : un jeton non
lié à la clé de l'agent (`unbound_token`) ou sans arguments fixés
(`unbound_args`) est refusé.

Une ligne de chaque côté :

```python
# l'agent
bot.send_call(url, "refund_order", {"order_id": 42, "amount": 80}, amount_arg="amount")
# le service qui exécute, qui ne croit que la clé publique du serveur
guard = AmtheGuard.load("amthe_adn.db.server_key.pub")
guard.execute(request.headers, request.get_data(), "refund_order", rembourser, amount_arg="amount")
```

Pour MCP, A2A, une base de données ou LangChain : `docs/QUICKSTART.md` dans
le dépôt.

Commandes installées :

| Commande | Rôle |
|---|---|
| `amthe` | la commande principale : `init`, `serve`, `policy`, `agent`, `check`, `stop`, `revoke`, `doctor`, `demo`... |
| `amthe-demo` | démonstration complète contre le vrai serveur |
| `amthe-mcp-proxy -- <serveur MCP>` | Amthe devant n'importe quel serveur MCP |
| `amthe-a2a-proxy --upstream <url> --name <agent> --server-key <.pub>` | Amthe devant un agent A2A |
| `amthe-gate --config gate.json --server-key <.pub>` | la garde qui exécute : SQL, shell, HTTP |
| `amthe-approve --agent <humain> list \| approve <id> \| reject <id>` | l'accord humain pour une action à risque |
| `amthe-deliberate --topic <sujet> --question <q> --model nom=manual\|openrouter:<id> ...` | délibération entre modèles, état au lieu de l'historique (v6) |
| `amthe-mcp-server` | les outils Amthe pour un client MCP (il expose Amthe, il ne bloque rien) |
| `amthe-mcp-remote` | les mêmes outils en HTTPS, pour claude.ai (connecteur personnalisé) |
| `amthe-mcp-keys` | les clés des clients payants du serveur distant |
| `amthe-witness` | témoin externe de l'audit (retour en arrière) |
| `amthe-replica` | réplique de secours vérifiée |

Modules : `amthe_llm_agent` (`AmtheAgent`), `amthe_guard` (`AmtheGuard`),
`amthe_signing`, `amthe_compact`, `amthe_formes`, `amthe_client`.
Documentation complète : `AGENTS.md` à la racine du dépôt.

Licences : le client de base (`amthe_client`, `amthe_llm_agent`, `amthe_signing`,
`amthe_guard`, `amthe_receipt`, `amthe_connect`) est sous Apache 2.0. Les autres
commandes et modules sont sous Business Source License 1.1 : gratuits hors
production et en production jusqu'à 3 agents, licence commerciale au-delà.
Détail : `LICENSING.md` à la racine du dépôt.
