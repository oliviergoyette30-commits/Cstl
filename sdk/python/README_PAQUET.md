# amthe — client Python de Amthe, sur le protocole Amthe

Contrôle des agents IA : un agent demande l'autorisation **avant** d'agir,
reçoit un jeton signé par le serveur, et le système qui exécute vérifie ce
jeton lui-même. Politique, plafonds de montant, audit infalsifiable.

Le paquet s'appelle `amthe`, comme le paquet TypeScript ; les commandes
et les modules gardent le nom du protocole, `amthe`.

```bash
pip install amthego          # une fois publie ; sinon : pip install ./sdk/python
pip install 'amthego[yaml]'  # pour les politiques en YAML (amthe.yaml)
docker run -d -p 5050:5050 -v amthe-data:/data ghcr.io/oliviergoyette30-commits/amthego   # le serveur
amthe-demo                                    # la demonstration, ~2 s
```

Sans Docker, le serveur se compile : `cargo build --release --bin amthe_parser`.

Commandes installées :

| Commande | Rôle |
|---|---|
| `amthe-demo` | démonstration complète contre le vrai serveur |
| `amthe-mcp-proxy -- <serveur MCP>` | Amthe devant n'importe quel serveur MCP |
| `amthe-a2a-proxy --upstream <url> --name <agent> --server-key <.pub>` | Amthe devant un agent A2A |
| `amthe-gate --config gate.json --server-key <.pub>` | la garde qui exécute : SQL, shell, HTTP |
| `amthe-approve --agent <humain> list \| approve <id> \| reject <id>` | l'accord humain pour une action à risque |
| `amthe-deliberate --topic <sujet> --question <q> --model nom=manual\|openrouter:<id> ...` | délibération entre modèles, état au lieu de l'historique (v6) |
| `amthe-mcp-server` | les outils Amthe pour un client MCP |
| `amthe-witness` | témoin externe de l'audit (retour en arrière) |

Modules : `amthe_llm_agent` (`AmtheAgent`), `amthe_guard` (`AmtheGuard`),
`amthe_signing`, `amthe_compact`, `amthe_formes`, `amthe_client`.
Documentation complète : `AGENTS.md` à la racine du dépôt.

Licences : le client de base (`amthe_client`, `amthe_llm_agent`, `amthe_signing`,
`amthe_guard`, `amthe_receipt`, `amthe_connect`) est sous Apache 2.0. Les autres
commandes et modules sont sous Business Source License 1.1 : gratuits hors
production et en production jusqu'à 3 agents, licence commerciale au-delà.
Détail : `LICENSING.md` à la racine du dépôt.
