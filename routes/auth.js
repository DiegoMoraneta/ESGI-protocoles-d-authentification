const express = require('express')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')
const crypto = require('crypto')
const db = require('../config/db')
const path = require('path')
const router = express.Router()
const logAudit = require('../config/auditLogger') // Logger pour les actions de connexion (bonus 3 du tp 2)
const checkJWT = require('../middlewares/authCheck')

// Lit un cookie dans l'en-tête brut (pas de cookie-parser installé)
const getCookie = (req, name) => {
  const header = req.headers.cookie
  if (!header) return undefined
  const found = header.split(';').find(c => c.trim().startsWith(`${name}=`))
  return found ? found.trim().split('=')[1] : undefined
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

router.post('/login', async (req, res) => {
  const username = req.body.username?.trim()
  const { password } = req.body

  if (!username || !password) {
    return res.status(400).send("Le nom d'utilisateur et le mot de passe sont requis.")
  }

  const user = db
    .prepare('SELECT id, username, password_hash FROM users WHERE username = ?')
    .get(username)

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).send("Nom d'utilisateur ou mot de passe incorrect.")
  }

  const accessToken = jwt.sign(
    { id: user.id, username: user.username },
    process.env.JWT_SECRET,
    { expiresIn: '15s' }
  )
  const refreshToken = crypto.randomBytes(40).toString('hex')
  const refreshTokenExpiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString()

  db.prepare(`
    INSERT INTO refresh_tokens (token, user_id, expires_at)
    VALUES (?, ?, ?)
  `).run(refreshToken, user.id, refreshTokenExpiresAt)

  res.cookie('token', accessToken, {
    maxAge: 15000,
    httpOnly: true,
    sameSite: 'strict'
  })
  res.cookie('refreshToken', refreshToken, {
    maxAge: 7 * 24 * 60 * 60 * 1000,
    httpOnly: true,
    sameSite: 'strict'
  })

  logAudit(user.username, 'LOGIN', req.ip, req.headers['user-agent'])
  res.redirect('/bat-computer')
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
    { expiresIn: '15s' }
  )

  res.cookie('token', accessToken, {
    maxAge: 15000,
    httpOnly: true,
    sameSite: 'strict'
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
  if (!user || !(await bcrypt.compare(oldPassword, user.password_hash))) {
    return res.status(403).send('Ancien mot de passe incorrect.')
  }

  const newHash = await bcrypt.hash(newPassword, 10)
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(newHash, user.id)

  res.status(200).send('Mot de passe modifié.')
})

module.exports = router