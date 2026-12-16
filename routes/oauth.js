const express = require('express')
const crypto = require('crypto')
const db = require('../config/db')
const { issueSession } = require('./auth')

const router = express.Router()

const BASE_URL = process.env.BASE_URL || 'http://localhost:3000'
const FB_VERSION = 'v25.0' // version de l'API Graph

// Un seul endroit par fournisseur.
const providers = {
  github: {
    authUrl: 'https://github.com/login/oauth/authorize',
    tokenUrl: 'https://github.com/login/oauth/access_token',
    userUrl: 'https://api.github.com/user',
    scope: 'read:user user:email',
    clientId: process.env.GITHUB_CLIENT_ID,
    clientSecret: process.env.GITHUB_CLIENT_SECRET,
    mapProfile: p => ({ id: p.id, name: p.login, email: p.email })
  },
  google: {
    authUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenUrl: 'https://oauth2.googleapis.com/token',
    userUrl: 'https://openidconnect.googleapis.com/v1/userinfo',
    scope: 'openid email profile',
    clientId: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    mapProfile: p => ({ id: p.sub, name: p.email, email: p.email })
  },
  // LIMITE DE L'IA : lors de l'ajout du scope 'public_profile,email', l'IA
  // n'a pas signalé que Meta pouvait répondre "Invalid Scopes: email".
  // Sur une app récente, la permission email doit d'abord être ajoutée dans
  // la console : Cas d'utilisation > Personnaliser > Autorisations.
  // La version v25.0 de l'API Graph a aussi été vérifiée dans la doc officielle,
  // une version retenue de mémoire pouvant avoir été retirée.
  facebook: {
    authUrl: `https://www.facebook.com/${FB_VERSION}/dialog/oauth`,
    tokenUrl: `https://graph.facebook.com/${FB_VERSION}/oauth/access_token`,
    userUrl: `https://graph.facebook.com/${FB_VERSION}/me?fields=id,name,email`,
    scope: 'public_profile,email',
    clientId: process.env.FACEBOOK_APP_ID,
    clientSecret: process.env.FACEBOOK_APP_SECRET,
    // L'identifiant reste unique même si plusieurs utilisateurs ont le même nom.
    mapProfile: p => ({ id: p.id, name: p.id, email: p.email })
  }
}

// Cookie court qui relie le retour du fournisseur au navigateur qui a lancé le flux.
// sameSite 'lax' (et pas 'strict') : au retour de GitHub, c'est une navigation
// venue d'un autre site, un cookie strict ne serait pas envoyé.
const txCookie = { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 10 * 60 * 1000 }

// GET /auth/github -> redirige vers la page de consentement
router.get('/:provider', (req, res, next) => {
  const provider = providers[req.params.provider]
  if (!provider) return next() // laisse passer /auth/login, etc.

  const state = crypto.randomBytes(16).toString('hex')
  const codeVerifier = crypto.randomBytes(32).toString('base64url')
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url')

  res.cookie('oauth_state', state, txCookie)
  res.cookie('oauth_verifier', codeVerifier, txCookie)

  const params = new URLSearchParams({
    client_id: provider.clientId,
    redirect_uri: `${BASE_URL}/auth/${req.params.provider}/callback`,
    response_type: 'code',
    scope: provider.scope,
    state,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256'
  })

  res.redirect(`${provider.authUrl}?${params}`)
})

// Lit un cookie dans l'en-tête brut (pas de cookie-parser)
const getCookie = (req, name) => {
  const found = (req.headers.cookie || '').split(';').find(c => c.trim().startsWith(`${name}=`))
  return found ? found.trim().split('=')[1] : undefined
}

// Messages fixes uniquement, jamais de texte venu de l'URL.
const fail = (res, status, message) =>
  res.status(status).send(`<h1>Connexion impossible</h1><p>${message}</p><a href="/auth/login">Retour</a>`)

router.get('/:provider/callback', async (req, res, next) => {
  const name = req.params.provider
  const provider = providers[name]
  if (!provider) return next()

  const { code, state, error } = req.query
  const savedState = getCookie(req, 'oauth_state')
  const codeVerifier = getCookie(req, 'oauth_verifier')

  res.clearCookie('oauth_state')
  res.clearCookie('oauth_verifier')

  if (error) return fail(res, 403, "Connexion annulée : vous avez refusé l'accès.")

  if (!code || !state || !savedState || state !== savedState || !codeVerifier) {
    return fail(res, 400, 'Requête invalide ou expirée, recommencez.')
  }

  try {
    const tokenRes = await fetch(provider.tokenUrl, {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: provider.clientId,
        client_secret: provider.clientSecret,
        code,
        redirect_uri: `${BASE_URL}/auth/${name}/callback`,
        grant_type: 'authorization_code',
        code_verifier: codeVerifier
      })
    })
    const tokenData = await tokenRes.json()
    if (!tokenData.access_token) return fail(res, 401, "Le fournisseur a refusé l'échange du code.")

    const profileRes = await fetch(provider.userUrl, {
      headers: { Authorization: `Bearer ${tokenData.access_token}`, Accept: 'application/json' }
    })
    const profile = provider.mapProfile(await profileRes.json())
    if (!profile.id || !profile.name) return fail(res, 502, 'Profil introuvable chez le fournisseur.')

    const user = db.prepare(`
      INSERT INTO users (username, provider, provider_id, email)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(provider, provider_id) DO UPDATE SET email = excluded.email
      RETURNING id, username
    `).get(`${name}_${profile.name}`, name, String(profile.id), profile.email || null)

    issueSession(res, user)
    res.redirect('/bat-computer')
  } catch (err) {
    console.error('OAuth callback error:', err.message)
    fail(res, 500, 'Erreur serveur pendant la connexion.')
  }
})

module.exports = router