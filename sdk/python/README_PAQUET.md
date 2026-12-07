# voidguard — client Python de Voidguard, sur le protocole Voidguard

Contrôle des agents IA : un agent demande l'autorisation **avant** d'agir,
reçoit un jeton signé par le serveur, et le système qui exécute vérifie ce
jeton lui-même. Politique, plafonds de montant, audit infalsifiable.

Le paquet s'appelle `voidguard`, comme le paquet TypeScript ; les commandes
et les modules gardent le nom du protocole, `voidguard`.

```bash
pip install voidguard          # une fois publie ; sinon : pip install ./sdk/python
pip install 'voidguard[yaml]'  # pour les politiques en YAML (voidguard.yaml)
docker run -d -p 5050:5050 -v voidguard-data:/data ghcr.io/oliviergoyette30-commits/voidguard   # le serveur
voidguard-demo                                    # la demonstration, ~2 s
```

Sans Docker, le serveur se compile : `cargo build --release --bin voidguard_parser`.

Commandes installées :

| Commande | Rôle |
|---|---|
| `voidguard-demo` | démonstration complète contre le vrai serveur |
| `voidguard-mcp-proxy -- <serveur MCP>` | Voidguard devant n'importe quel serveur MCP |
| `voidguard-a2a-proxy --upstream <url> --name <agent> --server-key <.pub>` | Voidguard devant un agent A2A |
| `voidguard-gate --config gate.json --server-key <.pub>` | la garde qui exécute : SQL, shell, HTTP |
| `voidguard-approve --agent <humain> list \| approve <id> \| reject <id>` | l'accord humain pour une action à risque |
| `voidguard-deliberate --topic <sujet> --question <q> --model nom=manual\|openrouter:<id> ...` | délibération entre modèles, état au lieu de l'historique (v6) |
| `voidguard-mcp-server` | les outils Voidguard pour un client MCP |
| `voidguard-witness` | témoin externe de l'audit (retour en arrière) |

Modules : `voidguard_llm_agent` (`VoidguardAgent`), `voidguard_guard` (`VoidguardGuard`),
`voidguard_signing`, `voidguard_compact`, `voidguard_formes`, `voidguard_client`.
Documentation complète : `AGENTS.md` à la racine du dépôt.

Licences : le client de base (`voidguard_client`, `voidguard_llm_agent`, `voidguard_signing`,
`voidguard_guard`, `voidguard_receipt`, `voidguard_connect`) est sous Apache 2.0. Les autres
commandes et modules sont sous Business Source License 1.1 : gratuits hors
production et en production jusqu'à 3 agents, licence commerciale au-delà.
Détail : `LICENSING.md` à la racine du dépôt.
