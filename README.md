# Batcave Security (TP4 - Arkham Citadel et TP5)

API Node/Express avec JWT + refresh tokens, Helmet et 2FA TOTP.

## Installation
npm install
npm start   (ou: node server.js)

Puis ouvrir http://localhost:3000/auth/login

## Fonctionnement
1. Inscription (/register.html)
2. Première connexion : activation 2FA (scan du QR code)
3. Connexions suivantes : identifiants puis code TOTP

## Configuration
Créer un fichier `.env` à la racine :
JWT_SECRET=une_chaine_aleatoire_longue
PORT=3000

## TP5 : OAuth 2.0 / OpenID Connect (GitHub, Google, Facebook)

Flux Authorization Code avec PKCE (state, code_verifier, code_challenge S256),
codé sans bibliothèque d'authentification (Express, fetch, crypto).

Variables `.env` supplémentaires :
```env
GITHUB_CLIENT_ID=...
GITHUB_CLIENT_SECRET=...
GOOGLE_CLIENT_ID=...
GOOGLE_CLIENT_SECRET=...
FACEBOOK_APP_ID=...
FACEBOOK_APP_SECRET=...
```

URI de redirection à déclarer chez chaque fournisseur :
`http://localhost:3000/auth/<github|google|facebook>/callback`

Test : ouvrir http://localhost:3000/auth/login et cliquer sur un bouton « Se connecter avec ... ».
Annulation chez le fournisseur (`?error=access_denied`) : page d'erreur propre.