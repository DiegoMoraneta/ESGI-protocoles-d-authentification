const express = require('express')
const db = require('./db')
const bcrypt = require('bcrypt')

const app = express()
const port = 3000

app.use(express.json())
app.use(express.static('public'))

app.post('/register', async (req, res) => {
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

const checkAuth = async (req, res, next) => {
  const authHeader = req.headers.authorization

  if (!authHeader || !authHeader.startsWith('Basic ')) {
    res.setHeader('WWW-Authenticate', 'Basic realm="Batcave"')
    return res.status(401).send('Authentification requise.')
  }

  const base64Credentials = authHeader.split(' ')[1]
  const decodedCredentials = Buffer.from(
    base64Credentials,
    'base64'
  ).toString()

  const [username, password] = decodedCredentials.split(':')

  const user = db
    .prepare('SELECT * FROM users WHERE username = ?')
    .get(username)

  const passwordMatches =
    user && await bcrypt.compare(password, user.password_hash)

  if (!passwordMatches) {
    res.setHeader('WWW-Authenticate', 'Basic realm="Batcave"')
    return res.status(401).send('Identifiants invalides.')
  }

  req.user = user
  next()
}

app.get('/bat-computer', checkAuth, (req, res) => {
  res.sendFile(`${__dirname}/private/bat-computer.html`)
})

app.get('/api/secrets', checkAuth, (req, res) => {
  const gadgets = [
    {
      name: 'Batarang',
      desc: 'Arme',
      image: '/images/bommerang.jpg'
    },
    {
      name: 'Batmobile',
      desc: 'Vehicule',
      image: '/images/Shitmobile.png'
    },
    {
      name: 'Bat-grappin',
      desc: 'Lance-grappin',
      image: '/images/grapplin-hook.jpg'
    }
  ]

  res.json(gadgets)
})


app.get('/api/me', checkAuth, (req, res) => {
  res.json({
    id: req.user.id,
    username: req.user.username
  })
})

app.post('/api/reports', checkAuth, (req, res) => {
  const { content } = req.body

  if (!content || !content.trim()) {
    return res.status(400).send('Le rapport ne peut pas etre vide.')
  }

  const report = db.prepare(`
    INSERT INTO reports (content, user_id)
    VALUES (?, ?)
  `).run(content.trim(), req.user.id)

  res.status(201).json({
    id: report.lastInsertRowid,
    message: 'Rapport enregistre.'
  })
})



app.listen(port, () => {
  console.log(`Server running at http://localhost:${port}/`)
})

