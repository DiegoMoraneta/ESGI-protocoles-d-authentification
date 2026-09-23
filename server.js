require('dotenv').config()

const express = require('express')
const session = require('express-session')
const SQLiteStore = require('connect-sqlite3')(session)
const authRoutes = require('./routes/auth')
const batcomputerRoutes = require('./routes/batcomputer')
  
const app = express()
const port = process.env.PORT || 3000

app.use(express.json())
app.use(express.urlencoded({ extended: true }))
app.use(express.static('public'))

app.use(session({
  name: 'bat_identity',
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  store: new SQLiteStore({ db: 'sessions.sqlite' }),
  cookie: {
    httpOnly: true,
    sameSite: 'strict',
    maxAge: 1800000
  }
}))

app.use('/auth', authRoutes)
app.use('/', batcomputerRoutes)

app.listen(port, () => {
  console.log(`Server running at http://localhost:${port}/`)
})