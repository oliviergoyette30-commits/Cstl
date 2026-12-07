# Vendre l'accès à Amthego, et publier les paquets

Ce guide part du service Render qui tourne déjà et va jusqu'à la première
vente. Chaque étape se fait dans un site web (Render, Stripe, PyPI, npm,
GitHub). Rien ici ne demande de toucher au code.

Les adresses ci-dessous utilisent `https://cstl.onrender.com`, l'adresse du
service actuel. Si vous changez d'adresse (un domaine à vous), remplacez-la
partout.

## 1. Render : un disque pour garder les clients

Sans disque, la liste des clients et leurs clés s'effacent à chaque
redémarrage. Il faut donc l'offre payante.

1. Service **Amthego** > **Settings** > **Instance Type** : choisissez
   **Starter** (environ 7 $ US par mois). Render demande une carte.
2. **Disks** > **Add Disk** : nom `amthego-data`, chemin **`/data`**, 1 Go.
3. **Environment** > **Edit**, ajoutez :
   - `AMTHE_MCP_BILLING_DB` = `/data/billing.db`
   - `AMTHE_CONTACT` = votre courriel de contact (il sera montré sur la page
     des offres)
4. **Save, rebuild, and deploy**. Attendez **Live**.

Vérifiez : `https://cstl.onrender.com/offres` affiche les offres (sans bouton
de paiement pour l'instant : « sur demande »).

Ne lancez pas de **Sync** du Blueprint : faites ces réglages à la main.

## 2. Stripe : d'abord en mode test

Faites tout en **mode test** (interrupteur « Test mode » de Stripe), puis
refaites-le en mode réel quand l'essai a marché.

1. **Produits** : créez 3 produits, chacun avec un prix **mensuel récurrent**
   en **USD**, exactement :
   - `solo` : **9,99**
   - `pro` : **19,99**
   - `master` : **99,99**

   Le serveur reconnaît la formule achetée par ce prix exact, hors taxes. Un
   autre prix ne donne aucune clé.
2. **Liens de paiement** : un lien par produit. Dans **Après le paiement**,
   choisissez « Rediriger vers votre site » et collez :
   `https://cstl.onrender.com/merci?session_id={CHECKOUT_SESSION_ID}`
   (tel quel : Stripe remplace `{CHECKOUT_SESSION_ID}` lui-même).
3. **Développeurs > Webhooks > Ajouter un point de terminaison** :
   - URL : `https://cstl.onrender.com/stripe/webhook`
   - événements : `checkout.session.completed`,
     `customer.subscription.updated`, `customer.subscription.deleted`
   - copiez le **secret de signature** (`whsec_...`).
4. Dans Render > **Environment** :
   - `AMTHE_STRIPE_WEBHOOK_SECRET` = le `whsec_...`
   - `AMTHE_STRIPE_PAYMENT_LINKS` = les trois liens, sur une ligne :
     `{"solo": "https://buy.stripe.com/...", "pro": "https://buy.stripe.com/...", "master": "https://buy.stripe.com/..."}`

   Puis **Save, rebuild, and deploy**.

## 3. L'essai complet, en mode test

1. Ouvrez `https://cstl.onrender.com/offres` : chaque formule a un bouton
   **S'abonner**.
2. Payez **solo** avec la carte de test `4242 4242 4242 4242`, une date
   future et n'importe quel code.
3. Stripe vous renvoie sur la page **Bienvenue** : elle montre la clé et
   l'adresse du connecteur, **une seule fois**.
4. Dans claude.ai, ajoutez un connecteur avec cette adresse
   (Authentification : **Aucune connexion**).
5. Dans une conversation, demandez d'écrire une règle avec l'outil
   `amthe_set_rules`, par exemple
   `principal MAY read_reports`, puis de vérifier avec `amthe_policy`.
6. Dans Stripe, annulez l'abonnement de test : l'adresse doit répondre
   « paiement requis ».

Si une étape échoue, regardez **Logs** dans Render.

## 4. Passer en mode réel

Refaites l'étape 2 en mode réel (les produits, les liens et le webhook du mode
test ne servent pas en réel), remplacez les deux variables dans Render, et
redéployez.

Hors du code, avant de vendre :
- des conditions d'utilisation et une politique de confidentialité (Stripe
  les demande aussi) ;
- les taxes : **Stripe Tax**, et l'inscription aux taxes de votre pays ou
  province quand vous y êtes tenu ;
- la licence du serveur : `LICENSING.md`.

## 5. Publier les paquets (PyPI et npm)

Une version publiée est définitive : la 0.1.0 ne pourra pas être remplacée,
une correction sortira en 0.1.1.

**PyPI** (`pip install amthego`) :
1. Sur pypi.org (double authentification obligatoire) : **Account settings >
   Publishing > Add a new pending publisher**, onglet GitHub :
   projet `amthego`, propriétaire `oliviergoyette30-commits`, dépôt
   `amthego`, workflow `release.yml`, environnement `pypi`.
2. Sur GitHub, dépôt amthego : **Settings > Environments > New environment**
   `pypi`.

**npm** (`npm install amthego`) :
1. Sur npmjs.com : un compte, puis **Access Tokens > Generate New Token**
   (« Granular », droit d'écriture, tous les paquets ; npm ne permet pas de
   viser un paquet qui n'existe pas encore).
2. Sur GitHub : **Settings > Environments > New environment** `npm`, puis
   dans cet environnement **Add environment secret** `NPM_TOKEN` = ce jeton.
3. Après la première publication : sur npmjs.com, paquet `amthego` >
   **Settings > Trusted publisher** (GitHub, ce dépôt, workflow
   `release.yml`, environnement `npm`), puis supprimez le secret et le
   jeton.

**L'image Docker** (le serveur, que le README du paquet Python indique) se
publie au même endroit. Ensuite, sur GitHub, **Packages > amthego > Package
settings > Change visibility > Public**.

**Lancer** : onglet **Actions > release > Run workflow**, cochez ce que vous
publiez (PyPI, npm, image), **Run workflow**.
