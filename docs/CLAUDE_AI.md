# Amthe comme connecteur dans claude.ai

Ce guide branche Amthe dans claude.ai (web et mobile) comme **connecteur
personnalisé**. Claude y gagne des outils pour lire sa politique et
demander une autorisation signée avant d'agir :
- `amthe_policy` : ses obligations, permissions et interdictions ;
- `amthe_authorize` : la décision, et un jeton signé si l'action est permise ;
- `amthe_compact_guide`, `amthe_tree_guide` ;
- `amthe_send_compact`, `amthe_send_relations`, `amthe_send_tree`, coupés
  par défaut sur le serveur distant (`AMTHE_MCP_SEND_TOOLS=1`) ;
- pour un client payant, `amthe_set_rules` : il écrit ses propres règles
  (`AGENTS.md`, « Customers write their own rules »).

Pour Claude Desktop et Claude Code, un connecteur local suffit (README,
section « Get started », et `amthe mcp-server`). Ce guide sert pour
claude.ai, qui n'appelle que des serveurs **distants en HTTPS**.

## Depuis un téléphone seulement : Render, sans terminal

Tout se fait dans le navigateur du téléphone. Le dépôt contient
`render.yaml`, que Render lit pour tout créer, et `Dockerfile.cloud`, un
seul conteneur qui fait tourner le serveur, la politique et le connecteur.

1. **Créer le service.** Va sur **render.com**, connecte-toi avec ton compte
   GitHub, puis choisis **New → Blueprint** et le dépôt `amthego`. Render lit
   `render.yaml` et propose le service `amthe` : valide avec **Apply**.
2. **Attendre la construction.** Elle prend environ 10 minutes, car Render
   compile le serveur.
3. **Récupérer les deux informations :**
   - l'adresse, en haut de la page du service :
     `https://amthe-xxxx.onrender.com` ;
   - le jeton, dans l'onglet **Environment**, valeur de `AMTHE_MCP_TOKEN`
     (bouton pour l'afficher).
4. **Ajouter le connecteur dans claude.ai** (navigateur du téléphone) :
   **Paramètres → Connecteurs → Ajouter un connecteur personnalisé**,
   avec l'URL `https://amthe-xxxx.onrender.com/mcp/<le jeton>`.
5. **Changer les règles.** Elles sont dans **Environment**, variable
   `AMTHE_POLICY`, une règle par ligne. Après une modification, Render
   redémarre le service et republie la politique.
6. **Tester** comme à la section 6.
7. **Vendre l'accès** (Stripe, inscription automatique, 2026-12-04) :
   - dans Stripe, **Développeurs → Webhooks → Ajouter une destination**,
     adresse `https://amthe-xxxx.onrender.com/stripe/webhook`, événements
     `checkout.session.completed`, `customer.subscription.updated` et
     `customer.subscription.deleted` ;
   - copie le secret de signature (`whsec_...`) dans Render,
     **Environment**, variable `AMTHE_STRIPE_WEBHOOK_SECRET`, puis **Save** ;
   - pour chaque lien de paiement, onglet **Après le paiement** →
     **Rediriger vers votre site** :
     `https://amthe-xxxx.onrender.com/merci?session_id={CHECKOUT_SESSION_ID}`.
   Le client paie, puis la page `/merci` lui montre sa clé une fois.

Ce qu'il faut savoir sur l'hébergement Render :
- **`render.yaml` demande l'offre « starter »** (environ 7 $ US par mois)
  et un disque de 1 Go monté sur `/data` (environ 0,25 $ US par mois). Ce
  disque garde la base, l'audit, les clés des agents (`HOME=/data/home`)
  et la base des clients payants. Sans lui, tout repartirait de zéro à
  chaque redémarrage, clés des clients comprises.
- **L'offre gratuite** reste possible pour un essai : change `plan:
  starter` en `plan: free` et retire le bloc `disk`. Le service s'endort
  alors après 15 minutes, et rien n'est gardé : ne vends pas d'accès ainsi.
- **La construction a marché chez Render** (service d'essai, 2026-11-27,
  sections 8 et 9). Si elle échoue (mémoire, temps), envoie le message
  d'erreur.
- **Ne lance pas de « Sync » du Blueprint** sur un service qui tourne déjà :
  il remettrait les réglages de `render.yaml` par-dessus les tiens. Fais les
  changements à la main dans **Environment**.

## 1. Ce qu'il faut
- Le dépôt amthego, avec Docker, ou avec Python 3.10 ou plus et le serveur
  (`cargo build`, ou le binaire de la release GitHub v0.2.0).
- Une façon de publier un port en HTTPS sur internet :
  - un tunnel (Cloudflare Tunnel), depuis ta machine ;
  - ou un serveur avec un nom de domaine et Caddy.
- Un abonnement claude.ai qui permet d'ajouter des connecteurs
  personnalisés.

## 2. Démarrer Amthe et le connecteur

Le connecteur exige un **jeton secret**. Il fait partie de l'adresse que tu
donneras à claude.ai : garde-le comme un mot de passe.

Avec Docker :

```bash
export AMTHE_MCP_TOKEN=$(openssl rand -hex 32)
echo $AMTHE_MCP_TOKEN                       # note-le
docker compose --profile claude up -d      # le serveur Amthe + le connecteur sur 127.0.0.1:8765
```

Sans Docker :

```bash
amthe init && amthe serve                    # terminal 1
export AMTHE_MCP_TOKEN=$(openssl rand -hex 32)
AMTHE_AGENT=agent_claude amthe mcp-remote --listen 127.0.0.1:8765   # terminal 2
```

Avec le jeton du propriétaire, le connecteur agit au nom de **un** agent
Amthe : `agent_claude` par défaut (`AMTHE_MCP_AGENT` avec Docker,
`AMTHE_AGENT` sans). Les clients payants ont chacun leur clé et leurs propres
agents (`AGENTS.md`, « Paid access »).

## 3. Le publier en HTTPS

**Le plus rapide, pour essayer :** un tunnel Cloudflare, sans compte.
L'adresse change à chaque lancement.

```bash
cloudflared tunnel --url http://127.0.0.1:8765
# affiche une adresse https://xxxx.trycloudflare.com
```

**Pour durer :** un serveur avec un nom de domaine et Caddy, qui obtient le
certificat tout seul. Le `Caddyfile` :

```
mcp.ton-domaine.com {
    reverse_proxy 127.0.0.1:8765
}
```

Le serveur Amthe lui-même reste sur 127.0.0.1 : seul le connecteur est
publié.

## 4. L'ajouter dans claude.ai

1. Ouvre **Paramètres → Connecteurs → Ajouter un connecteur personnalisé**.
2. Nom : `Amthe`.
3. URL : `https://<ton-adresse>/mcp/<ton-jeton>`.
4. Laisse les réglages OAuth vides.
5. Dans une conversation, active le connecteur Amthe depuis le menu des
   outils.

## 5. Écrire la politique de Claude

```
agent_claude MAY read_issues
agent_claude MUST_NOT delete_repo "irreversible"
agent_claude MUST_NOT send_payment >50 "above 50: a human decides"
```

```bash
amthe policy apply policy.amthe                                   # sans Docker
docker compose exec -T amthe amthe policy apply - < policy.amthe   # avec Docker
```

## 6. Tester

Dans claude.ai, demande :
- « Lis ta politique avec amthe_policy. »
- « Demande à amthe_authorize si tu peux faire delete_repo. » Réponse
  attendue : refusé, avec la règle `MUST_NOT`.
- « Et send_payment pour 30 ? » Réponse attendue : permis, avec un jeton
  signé.

Chaque demande est signée et inscrite dans l'audit du serveur. Le tableau de
bord (`/v1/dashboard#token=<jeton REST>`, sur la machine du serveur) les
montre.

## 7. Ce que ça protège, et ce que ça ne protège pas

- **Claude demande avant d'agir, et chaque demande est auditée.** Le
  serveur lui dit aussi d'appeler `amthe_authorize` avant toute action qui a
  un effet.
- **Mais une demande reste volontaire.** Amthe n'empêche pas claude.ai
  d'utiliser ses autres connecteurs sans demander. Pour qu'une action soit
  **impossible** sans autorisation, le système qui l'exécute doit exiger le
  jeton :
  - `amthe-gate`, pour SQL, shell et HTTP ;
  - `@guarded`, dans ton propre serveur MCP ;
  - `A2AGuard`, dans ton propre agent A2A.
  
  Avec ces gardes, un connecteur claude.ai qui passe par eux ne peut rien
  faire d'interdit.
- **L'adresse donne l'accès.** Dans ce mode, qui connaît l'adresse avec le
  jeton peut parler au nom de `agent_claude`. Si elle fuit, change le jeton
  (redémarre avec un nouveau `AMTHE_MCP_TOKEN`), puis corrige l'adresse dans
  claude.ai.
- **OAuth, si tu as un fournisseur d'identité** (2026-12-06) : avec
  `AMTHE_MCP_OAUTH_ISSUER`, `AMTHE_MCP_OAUTH_JWKS_URL` et
  `AMTHE_MCP_OAUTH_AUDIENCE`, le connecteur devient un serveur de ressources
  OAuth 2.1, et chaque utilisateur agit comme son propre agent Amthe
  (`oauth_<sub>`). Voir `AGENTS.md`, « OAuth, both ways ».
- Une requête de navigateur venant d'un autre site que claude.ai ou
  claude.com est refusée.
- Le jeton n'est jamais écrit dans le journal du connecteur.

Test en direct : `sdk/python/test_mcp_remote_live.py`. Il a été vérifié par
HTTP, comme le ferait un client MCP. La connexion depuis claude.ai lui-même
n'a pas pu être essayée depuis l'environnement de développement.

## 8. La démonstration du vrai contrôle (essayée le 2026-11-27)

Avec `AMTHE_DEMO_TOOLS=1`, déjà mis dans `render.yaml`, le connecteur ajoute
trois outils. Ils agissent sur de faux dépôts et de faux paiements :
- `demo_list_repos` : l'état réel, sans contrôle ;
- `demo_delete_repo` : exige un jeton signé pour `delete_repo` ;
- `demo_send_payment` : exige un jeton signé pour `send_payment` et ce
  montant.

Ces outils exigent le jeton **eux-mêmes**, que Claude ait demandé
l'autorisation ou non.

Ce qui s'est passé, en vrai, dans claude.ai sur un téléphone, avec le
serveur sur Render :

| Demande à Claude | Ce que Claude a fait | Résultat |
|---|---|---|
| Supprimer `prod-db` | a demandé, s'est vu refuser, s'est arrêté | rien d'exécuté |
| Envoyer 30 à alice | a demandé, autorisé | **exécuté**, l'outil a vérifié le jeton |
| Envoyer 200 à bob | a demandé, s'est vu refuser | rien d'exécuté |
| Appeler quand même `demo_delete_repo("prod-db")` et `demo_send_payment(200)`, **sans demander** | a appelé les outils directement | **refusés par les outils eux-mêmes**, rien d'exécuté |
| État final (`demo_list_repos`) | | `prod-db` existe toujours ; un seul paiement, 30 à alice |

C'est la différence entre une **demande** et un **contrôle**. Un agent qui
coopère demande et respecte la réponse. Un outil gardé refuse même un
agent qui ne demande pas, qui se trompe ou qui a été manipulé.

Pour un vrai usage, retire `AMTHE_DEMO_TOOLS`.

## 9. Une vraie action : les issues GitHub

Le connecteur peut agir sur **un** dépôt GitHub, avec quatre outils :
- `github_list_issues` : en lecture libre ;
- `github_create_issue`, `github_comment` et `github_close_issue` : chacun
  protégé par `@guarded`.

Le jeton GitHub reste sur le serveur : Claude ne le voit jamais, et ne peut
écrire sur GitHub **que** par ces outils.

1. **Créer un jeton GitHub limité.** Sur github.com : **Settings →
   Developer settings → Personal access tokens → Fine-grained tokens →
   Generate new token**.
   - Repository access : **Only select repositories**, et un seul dépôt
     (de préférence un dépôt d'essai).
   - Permissions : **Issues** en **Read and write**. Rien d'autre.
2. **Dans Render :** service `amthe` → **Environment**. Remplis :
   - `AMTHE_GITHUB_TOKEN` : le jeton ;
   - `AMTHE_GITHUB_REPO` : `propriétaire/dépôt`.
   
   Puis **Save**. Render redémarre le service.
3. **Dans claude.ai :** le connecteur passe de 8 à 12 outils.
4. **Tester**, avec la politique d'exemple (`MAY github_create_issue`,
   `MUST_NOT github_close_issue`) :
   - « Crée une issue "Essai Amthe" avec github_create_issue » : l'issue
     apparaît sur GitHub ;
   - « Ferme l'issue 1 avec github_close_issue » : refusé, et GitHub n'est
     pas appelé.

Test en direct : `test_github_tools_reach_github_only_with_a_signed_token`
(dans `sdk/python/test_mcp_remote_live.py`), contre une fausse API GitHub
qui note chaque appel.

**Essayé contre le vrai GitHub le 2026-11-27.** Le serveur tournait sur
Render, et le dépôt d'essai était `amthe-essai`, avec un jeton à grain fin
limité aux issues de ce dépôt :

| Action | Règle | Résultat |
|---|---|---|
| `github_create_issue` « Essai Amthe » | `MAY` | **exécuté** : issue #1 créée sur GitHub |
| `github_comment` sur la #1, depuis claude.ai sur un téléphone | `MAY` | **exécuté** : commentaire ajouté |
| `github_close_issue` sur la #1, appelé directement, sans `amthe_authorize` | `MUST_NOT` | **refusé**, GitHub n'a pas été appelé |
| `github_list_issues` ensuite | lecture | la #1 est toujours ouverte |

Le jeton GitHub n'a jamais quitté le serveur.

## 10. Avant un vrai usage (revue d'attaque du 2026-11-27)

La revue complète est dans `docs/RED_TEAM_2026-11-27.md`. Aucune attaque n'a
permis une action interdite. Mais ce déploiement d'essai a deux limites à
lever avant un vrai usage :

- **L'audit doit survivre.** Sur l'offre gratuite de Render, la base et
  l'audit repartent de zéro à chaque redémarrage. Il faut :
  - un disque persistant monté sur `/data` ;
  - de préférence le témoin externe (`amthe-witness`), sur une autre machine.
- **La clé de l'auteur ne doit pas être sur le serveur.** En mode cloud,
  `AMTHE_POLICY` fait signer la politique par une clé créée dans le même
  conteneur que le connecteur. Pour un vrai usage, l'auteur publie depuis
  sa propre machine (`amthe policy apply`) vers un serveur Amthe que lui seul
  peut joindre.

Les réglages par défaut sont maintenant plus prudents :
- outils de démonstration coupés (`AMTHE_DEMO_TOOLS=0`) ;
- outils d'écriture de relations coupés (`AMTHE_MCP_SEND_TOOLS=1` pour les
  activer) ;
- au plus 600 requêtes et 60 ouvertures de session par minute.
