const express = require('express')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')
const crypto = require('crypto')
const { authenticator } = require('@otplib/preset-v11')
const QRCode = require('qrcode')
const db = require('../config/db')
const path = require('path')
const router = express.Router()
const logAudit = require('../config/auditLogger') // Logger pour les actions de connexion (bonus 3 du tp 2)
const checkJWT = require('../middlewares/authCheck')

const APP_NAME = 'Batcave'
const isProduction = process.env.NODE_ENV === 'production'
const ACCESS_TOKEN_SECONDS = 15
const REFRESH_TOKEN_DAYS = 7

// Tolère un décalage d'horloge d'un pas (30 s) entre le serveur et le téléphone
authenticator.options = { window: 1 }

// Options communes des cookies : httpOnly (pas lisible par JS), sameSite strict (anti-CSRF),
// secure (HTTPS uniquement, activé en production)
const cookieBase = {
  httpOnly: true,
  sameSite: 'strict',
  secure: isProduction
}

// Lit un cookie dans l'en-tête brut (pas de cookie-parser installé)
const getCookie = (req, name) => {
  const header = req.headers.cookie
  if (!header) return undefined
  const found = header.split(';').find(c => c.trim().startsWith(`${name}=`))
  return found ? found.trim().split('=')[1] : undefined
}

// Crée le jeton d'accès et le refresh token, puis les place dans des cookies sécurisés
const issueSession = (res, user) => {
  const accessToken = jwt.sign(
    { id: user.id, username: user.username },
    process.env.JWT_SECRET,
    { expiresIn: ACCESS_TOKEN_SECONDS }
  )
  const refreshToken = crypto.randomBytes(40).toString('hex')
  const refreshTokenExpiresAt = new Date(
    Date.now() + REFRESH_TOKEN_DAYS * 24 * 60 * 60 * 1000
  ).toISOString()

  db.prepare(`
    INSERT INTO refresh_tokens (token, user_id, expires_at)
    VALUES (?, ?, ?)
  `).run(refreshToken, user.id, refreshTokenExpiresAt)

  res.cookie('token', accessToken, {
    ...cookieBase,
    maxAge: ACCESS_TOKEN_SECONDS * 1000
  })
  res.cookie('refreshToken', refreshToken, {
    ...cookieBase,
    maxAge: REFRESH_TOKEN_DAYS * 24 * 60 * 60 * 1000
  })
}

router.get('/login', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'views', 'login.html'))
})

router.post('/register', async (req, res) => {
  const username = req.body.username?.trim()
  const { password } = req.body

  if (!username || username.includes(' ')) {
    return res.status(400).send("Le nom d'utilisateur est invalide.")
  }

  if (!password || password.length < 8) {
    return res.status(400).send(
      'Le mot de passe doit contenir au moins 8 caracteres.'
    )
  }

  const existingUser = db
    .prepare('SELECT id FROM users WHERE username = ?')
    .get(username)

  if (existingUser) {
    return res.status(409).send("Ce nom d'utilisateur est déjà utilisé.")
  }

  const passwordHash = await bcrypt.hash(password, 10)

  db.prepare(`
    INSERT INTO users (username, password_hash)
    VALUES (?, ?)
  `).run(username, passwordHash)

  res.status(201).send('Utilisateur cree avec succes.')
})

// Étape 6 : premier facteur (mot de passe). Aucun jeton n'est distribué ici.
router.post('/login', async (req, res) => {
  const username = req.body.username?.trim()
  const { password } = req.body

  if (!username || !password) {
    return res.status(400).send("Le nom d'utilisateur et le mot de passe sont requis.")
  }

  const user = db
    .prepare('SELECT id, username, password_hash, two_factor_enabled FROM users WHERE username = ?')
    .get(username)

  if (!user || !user.password_hash || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).send("Nom d'utilisateur ou mot de passe incorrect.")
  }

  // 2FA obligatoire : aucun jeton n'est distribué sans elle
  if (user.two_factor_enabled === 0) {
    return res.status(403).json({
      message: "L'activation de la 2FA est obligatoire avant la connexion."
    })
  }

  // Premier facteur validé : on attend le code TOTP, toujours sans jeton
  res.json({
    requires2FA: true,
    message: 'Étape 1 validée. Veuillez fournir votre code TOTP.',
    username: user.username
  })
})

// Étape 4 : initialisation de la 2FA (premier facteur ré-vérifié par identifiant + mot de passe)
router.post('/2fa/setup', async (req, res) => {
  const username = req.body.username?.trim()
  const { password } = req.body

  if (!username || !password) {
    return res.status(400).send("Le nom d'utilisateur et le mot de passe sont requis.")
  }

  const user = db
    .prepare('SELECT id, username, password_hash, two_factor_enabled FROM users WHERE username = ?')
    .get(username)

  if (!user || !user.password_hash || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).send("Nom d'utilisateur ou mot de passe incorrect.")
  }

  if (user.two_factor_enabled === 1) {
    return res.status(409).send('La 2FA est déjà activée pour ce compte.')
  }

  const secret = authenticator.generateSecret()
  const otpauthUrl = authenticator.keyuri(user.username, APP_NAME, secret)

  // Secret enregistré en attente : two_factor_enabled reste à 0
  db.prepare('UPDATE users SET two_factor_secret = ? WHERE id = ?').run(secret, user.id)

  const qrCode = await QRCode.toDataURL(otpauthUrl)

  res.json({ qrCode, secret })
})

// Étape 5 : confirmation de la 2FA avec le premier code à 6 chiffres
router.post('/2fa/confirm', (req, res) => {
  const username = req.body.username?.trim()
  const token = String(req.body.token ?? '').trim()

  if (!username || !token) {
    return res.status(400).send("Le nom d'utilisateur et le code sont requis.")
  }

  const user = db
    .prepare('SELECT id, two_factor_secret FROM users WHERE username = ?')
    .get(username)

  if (!user || !user.two_factor_secret) {
    return res.status(400).send('Aucune activation de la 2FA en attente pour ce compte.')
  }

  if (!authenticator.check(token, user.two_factor_secret)) {
    return res.status(401).send('Code invalide ou expiré.')
  }

  db.prepare('UPDATE users SET two_factor_enabled = 1 WHERE id = ?').run(user.id)

  res.status(200).json({ message: 'La 2FA est activée.' })
})

// Étape 7 : second facteur (code TOTP). Les jetons sont distribués ici.
router.post('/verify-2fa', (req, res) => {
  const username = req.body.username?.trim()
  const token = String(req.body.token ?? '').trim()

  if (!username || !token) {
    return res.status(400).send("Le nom d'utilisateur et le code sont requis.")
  }

  const user = db
    .prepare('SELECT id, username, two_factor_secret, two_factor_enabled FROM users WHERE username = ?')
    .get(username)

  if (!user || user.two_factor_enabled !== 1 || !authenticator.check(token, user.two_factor_secret)) {
    return res.status(401).send('Code invalide ou expiré.')
  }

  issueSession(res, user)

  logAudit(user.username, 'LOGIN', req.ip, req.headers['user-agent'])
  res.status(200).json({ message: 'Authentification complète.' })
})

router.post('/refresh', (req, res) => {
  const refreshToken = getCookie(req, 'refreshToken')

  if (!refreshToken) {
    return res.status(401).send('Refresh token manquant.')
  }

  const storedToken = db
    .prepare('SELECT user_id, expires_at FROM refresh_tokens WHERE token = ?')
    .get(refreshToken)

  if (!storedToken || new Date(storedToken.expires_at) <= new Date()) {
    if (storedToken) {
      db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(refreshToken)
    }
    res.clearCookie('refreshToken')
    res.clearCookie('token')
    return res.status(401).send('Refresh token invalide ou expiré.')
  }

  const user = db
    .prepare('SELECT id, username FROM users WHERE id = ?')
    .get(storedToken.user_id)

  if (!user) {
    db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(refreshToken)
    res.clearCookie('refreshToken')
    res.clearCookie('token')
    return res.status(401).send('Refresh token invalide ou expiré.')
  }

  const accessToken = jwt.sign(
    { id: user.id, username: user.username },
    process.env.JWT_SECRET,
    { expiresIn: ACCESS_TOKEN_SECONDS }
  )

  res.cookie('token', accessToken, {
    ...cookieBase,
    maxAge: ACCESS_TOKEN_SECONDS * 1000
  })
  res.sendStatus(200)
})

router.get('/logout', (req, res) => {
  const refreshToken = getCookie(req, 'refreshToken')

  if (refreshToken) {
    const storedToken = db
      .prepare(`
        SELECT users.username
        FROM refresh_tokens
        JOIN users ON users.id = refresh_tokens.user_id
        WHERE refresh_tokens.token = ?
      `)
      .get(refreshToken)

    db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(refreshToken)

    if (storedToken) {
      logAudit(storedToken.username, 'LOGOUT', req.ip, req.headers['user-agent'])
    }
  }

  res.clearCookie('token')
  res.clearCookie('refreshToken')
  res.redirect('/auth/login')
})

// Au moins 12 caractères, 1 majuscule, 1 minuscule, 1 chiffre, 1 caractère spécial
const STRONG_PASSWORD = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{12,}$/

router.post('/change-password', checkJWT, async (req, res) => {
  const { oldPassword, newPassword } = req.body

  if (!oldPassword || !newPassword) {
    return res.status(400).send('Ancien et nouveau mot de passe requis.')
  }

  // Robustesse : validée côté serveur, jamais seulement dans le frontend
  if (!STRONG_PASSWORD.test(newPassword)) {
    return res.status(400).send(
      'Le nouveau mot de passe doit contenir au moins 12 caractères, une majuscule, une minuscule, un chiffre et un caractère spécial.'
    )
  }

  const user = db
    .prepare('SELECT id, password_hash FROM users WHERE id = ?')
    .get(req.user.id)

  // Authenticité : l'ancien mot de passe doit correspondre au hash en base
  if (!user || !user.password_hash || !(await bcrypt.compare(oldPassword, user.password_hash))) {
    return res.status(403).send('Ancien mot de passe incorrect.')
  }

  const newHash = await bcrypt.hash(newPassword, 10)
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(newHash, user.id)

  res.status(200).send('Mot de passe modifié.')
})

module.exports = router
module.exports.issueSession = issueSession