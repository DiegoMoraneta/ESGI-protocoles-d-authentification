const jwt = require('jsonwebtoken')

const checkJWT = (req, res, next) => {
  const cookieHeader = req.headers.cookie
  if (!cookieHeader) {
    return res.status(401).json({ erreur: 'Aucun jeton fourni.' })
  }

  const tokenCookie = cookieHeader
    .split(';')
    .find(c => c.trim().startsWith('token='))
  if (!tokenCookie) {
    return res.status(401).json({ erreur: 'Jeton introuvable.' })
  }

  const token = tokenCookie.trim().split('=')[1]

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET)
    next()
  } catch (error) {
    return res.status(401).json({ erreur: 'Jeton invalide ou expiré.' })
  }
}

module.exports = checkJWT