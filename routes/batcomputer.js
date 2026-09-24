const express = require('express')
const path = require('path')
const db = require('../config/db')
const isAuthenticated = require('../middlewares/authCheck')
const checkFingerprint = require('../middlewares/checkFingerprint')

const router = express.Router()

router.get('/bat-computer', isAuthenticated, checkFingerprint, (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'private', 'bat-computer.html'))
})

router.get('/api/secrets', isAuthenticated, checkFingerprint, (req, res) => {
  const gadgets = [
    { name: 'Batarang', desc: 'Arme', image: '/images/bommerang.jpg' },
    { name: 'Batmobile', desc: 'Vehicule', image: '/images/Shitmobile.png' },
    { name: 'Bat-grappin', desc: 'Lance-grappin', image: '/images/grapplin-hook.jpg' }
  ]
  res.json(gadgets)
})

router.get('/api/me', isAuthenticated, checkFingerprint, (req, res) => {
  res.json({
    id: req.session.user.id,
    username: req.session.user.username
  })
})

router.post('/api/reports', isAuthenticated, checkFingerprint, (req, res) => {
  const { content } = req.body

  if (!content || !content.trim()) {
    return res.status(400).send('Le rapport ne peut pas etre vide.')
  }

  const report = db.prepare(`
    INSERT INTO reports (content, user_id)
    VALUES (?, ?)
  `).run(content.trim(), req.session.user.id)

  res.status(201).json({
    id: report.lastInsertRowid,
    message: 'Rapport enregistre.'
  })
})

module.exports = router