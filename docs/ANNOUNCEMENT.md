# Messages de présentation

Deux versions courtes, à copier : une en anglais (Hacker News, Reddit,
GitHub, LinkedIn) et une en français. Elles ne promettent que ce qui est
mesuré dans le dépôt.

## English

**Voidguard: AI agents ask before they act, and the system that acts checks the answer**

I've spent the last months building Voidguard, a control layer
for AI agents (Rust server, Python and TypeScript SDKs). The server is
source-available under the Business Source License: free to read and test,
and free in production with up to 3 agents. The client SDKs are Apache 2.0.

The idea: the decision and the action are separated by a signed token.
1. The agent asks the Voidguard server before acting.
2. The server decides from signed rules that only designated authors can
   write.
3. If allowed, it returns a token signed with its own key. The token is
   bound to that agent, that action and that amount, and is valid once.
4. The system that executes (a database gate, an MCP or A2A proxy, a
   decorator on an MCP tool) checks the token itself, and refuses
   anything else.
5. Every decision goes into an audit chain signed by the server.

What I measured, with the scripts in the repo:
- **Against the real OPA (1.23.0, signed bundles), on 12 attacks on the
  policy channel:** OPA was compromised in 4 cases (a replayed old bundle
  activated again, a dropped update, reordering). Voidguard in 0.
- **In claude.ai, from a phone:** Claude created and commented a real
  GitHub issue through a Voidguard-guarded tool. When it tried to close the
  issue directly, without asking, the tool refused and GitHub was never
  called.
- **Tool results converted losslessly** to an indented tree before they
  reach the model: −44 % characters on real API responses returned as
  indented JSON.

What it is not:
- Its prompt-injection detection is pattern-based. On public attacks
  (AgentDojo, BIPIA), it catches 135 of the 135 injections that announce
  themselves and 0 of the 152 bare instructions, with 0 false alarms on
  200 legitimate texts. That is why it also taints the session after any
  untrusted source, and then refuses or escalates sensitive tools, whether
  or not anything was detected.
- It is young and has no production users yet.
- No external security audit has been done. An attack review is in the
  repo (`docs/RED_TEAM_2026-11-27.md`).

Try it: `docker compose up -d && docker compose exec voidguard voidguard demo`.
Repo: https://github.com/oliviergoyette30-commits/Cstl

Feedback, attacks and a pilot team are all welcome.

## Français

**Voidguard : les agents IA demandent avant d'agir, et le système qui agit vérifie la réponse**

Depuis plusieurs mois, je construis Voidguard, une couche de contrôle
pour agents IA (serveur en Rust, SDK Python et TypeScript). Le
serveur est sous Business Source License : gratuit à lire et à tester, et
en production jusqu'à 3 agents. Les SDK clients sont sous Apache 2.0.

Le principe : la décision et l'action sont séparées par un jeton signé.
L'agent demande au serveur avant d'agir. Le serveur décide à partir de
règles signées et, s'il autorise, rend un jeton signé, valable une seule
fois, pour cette action et ce montant. Le système qui exécute vérifie
lui-même ce jeton. Tout est inscrit dans un audit signé.

Mesuré :
- **Face au vrai OPA, avec ses paquets signés, sur 12 attaques :** OPA est
  compromis dans 4 cas, Voidguard dans aucun.
- **Dans claude.ai, depuis un téléphone :** Claude a créé et commenté une
  vraie issue GitHub. Quand il a tenté de la fermer sans demander,
  l'outil a refusé, et GitHub n'a jamais été appelé.
- **Résultats d'outils convertis sans perte :** −44 % de caractères sur de
  vraies réponses d'API en JSON indenté.

Limites :
- la détection d'injection de prompt repose sur des motifs : elle voit
  135 attaques publiques sur 135 quand elles s'annoncent, et 0 sur 152
  quand ce sont des consignes nues. C'est pourquoi, après une source non
  fiable, la session est contaminée et les outils sensibles sont refusés,
  détection ou pas ;
- projet jeune, sans utilisateurs en production ;
- pas encore d'audit de sécurité externe.

Essayer : `docker compose up -d && docker compose exec voidguard voidguard demo`
Dépôt : https://github.com/oliviergoyette30-commits/Cstl

Les retours, les attaques et les équipes pilotes sont bienvenus.
