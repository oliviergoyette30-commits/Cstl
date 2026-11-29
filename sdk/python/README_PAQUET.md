# cstl-control — client Python du serveur CSTL

Contrôle des agents IA : un agent demande l'autorisation **avant** d'agir,
reçoit un jeton signé par le serveur, et le système qui exécute vérifie ce
jeton lui-même. Politique, plafonds de montant, audit infalsifiable.

Le paquet s'appelle `cstl-control` (le nom `cstl` est pris sur PyPI) ; les
commandes et les modules gardent le nom `cstl`.

```bash
pip install cstl-control                     # une fois publie ; sinon : pip install ./sdk/python
pip install 'cstl-control[yaml]'             # pour les politiques en YAML (cstl.yaml)
docker run -d -p 5050:5050 -v cstl-data:/data ghcr.io/oliviergoyette30-commits/cstl   # le serveur
cstl-demo                                    # la demonstration, ~2 s
```

Sans Docker, le serveur se compile : `cargo build --release --bin cstl_parser`.

Commandes installées :

| Commande | Rôle |
|---|---|
| `cstl-demo` | démonstration complète contre le vrai serveur |
| `cstl-mcp-proxy -- <serveur MCP>` | CSTL devant n'importe quel serveur MCP |
| `cstl-a2a-proxy --upstream <url> --name <agent> --server-key <.pub>` | CSTL devant un agent A2A |
| `cstl-gate --config gate.json --server-key <.pub>` | la garde qui exécute : SQL, shell, HTTP |
| `cstl-approve --agent <humain> list \| approve <id> \| reject <id>` | l'accord humain pour une action à risque |
| `cstl-deliberate --topic <sujet> --question <q> --model nom=manual\|openrouter:<id> ...` | délibération entre modèles, état au lieu de l'historique (v6) |
| `cstl-mcp-server` | les outils CSTL pour un client MCP |
| `cstl-witness` | témoin externe de l'audit (retour en arrière) |

Modules : `cstl_llm_agent` (`CstlAgent`), `cstl_guard` (`CstlGuard`),
`cstl_signing`, `cstl_compact`, `cstl_formes`, `cstl_client`.
Documentation complète : `AGENTS.md` à la racine du dépôt.
