# Batcave Security (TP4 - Arkham Citadel)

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