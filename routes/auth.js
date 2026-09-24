const express = require('express')
const bcrypt = require('bcrypt')
const db = require('../config/db')
const path = require('path')
const router = express.Router()
const logAudit = require('../config/auditLogger') // Logger pour les actions de connexion (bonus 3 du tp 2)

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

  req.session.regenerate((err) => {
    if (err) {
      return res.status(500).send('Impossible de creer la session.')
    }

    req.session.user = {
      id: user.id,
      username: user.username,
      ip: req.ip,
      userAgent: req.headers['user-agent']
    }

    req.session.save((err) => {
      if (err) {
        return res.status(500).send('Impossible de sauvegarder la session.')
      }
      logAudit(user.username, 'LOGIN', req.ip, req.headers['user-agent'])
      res.redirect('/bat-computer')
    })
  })
})

router.get('/logout', (req, res) => {
  const username = req.session.user.username

  req.session.destroy((err) => {
    if (err) {
      return res.status(500).send('Impossible de detruire la session.')
    }

    logAudit(username, 'LOGOUT', req.ip, req.headers['user-agent'])
    res.clearCookie('bat_identity')
    res.redirect('/auth/login')
  })
})

module.exports = router