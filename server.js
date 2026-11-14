require('dotenv').config()

const express = require('express')
const helmet = require('helmet')
const authRoutes = require('./routes/auth')
const batcomputerRoutes = require('./routes/batcomputer')
  
const app = express()
const port = process.env.PORT || 3000

app.use(helmet())
app.use(express.json())
app.use(express.urlencoded({ extended: true }))
app.use(express.static('public'))

app.use('/auth', authRoutes)
app.use('/api/auth', authRoutes)
app.use('/', batcomputerRoutes)

app.listen(port, () => {
  console.log(`Server running at http://localhost:${port}/`)
})