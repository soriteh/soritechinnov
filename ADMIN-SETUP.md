# Configuration de l'administration SIB

L'administration utilise le site GitHub Pages existant et une API Vercel séparée. Aucun service de base de données n'est utilisé.

## 1. Créer le jeton GitHub

Créer un jeton GitHub fine-grained limité au dépôt `soriteh/soritechinnov` avec :
- Repository permissions → Contents : **Read and write**
- Aucun autre accès n'est nécessaire.

Ne jamais placer ce jeton dans le dépôt ou dans le navigateur.

## 2. Générer le hash du mot de passe

Sur un ordinateur disposant de Node.js, exécuter :

```bash
node scripts/generate-admin-hash.cjs
```

Saisir un mot de passe administrateur long et unique (12 caractères minimum). Copier uniquement le hash affiché.

## 3. Configurer les variables Vercel

Dans le projet `soritechinnov-admin-api`, ouvrir Settings → Environment Variables et ajouter les variables suivantes pour **Production** :

| Variable | Valeur |
|---|---|
| `GITHUB_TOKEN` | Jeton fine-grained créé à l'étape 1 |
| `ADMIN_PASSWORD_HASH` | Hash généré à l'étape 2 |
| `SESSION_SECRET` | Secret aléatoire d'au moins 32 caractères |

Pour générer le secret de session avec Node.js :

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"
```

Ajouter également `GITHUB_BRANCH` avec la valeur `main` si vous souhaitez préciser explicitement la branche de publication.

Après avoir enregistré les variables, redéployer le projet Vercel pour les prendre en compte.

## 4. Publication

Le code est préparé sur la branche `admin-panel`. Après vérification et fusion vers `main` :
- GitHub Pages publiera automatiquement le dossier `admin/`.
- L'API Vercel sera disponible sur `https://soritechinnov-admin-api.vercel.app/api/admin`.
- L'espace d'administration sera accessible sur `https://soriteh.github.io/soritechinnov/admin/`.

Les modifications du contenu sont enregistrées dans `content/site-content.json`. Chaque sauvegarde crée un commit GitHub ; le workflow GitHub Pages republie ensuite le site.

## Limites de cette première version

Cette version permet de modifier les textes de l'accueil, des services, des formations et de la section contact. Les galeries, produits, partenaires, demandes entrantes et gestion multi-utilisateurs ne sont pas encore administrables depuis l'interface. Le formulaire public continue d'ouvrir WhatsApp et ne conserve pas les demandes sur le serveur.
