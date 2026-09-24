const logAudit = require('../config/auditLogger')

const checkFingerprint = (req, res, next) => {
  const currentIp = req.ip
  const currentUserAgent = req.headers['user-agent']

  const sessionIp = req.session.user.ip
  const sessionUserAgent = req.session.user.userAgent
  const username = req.session.user.username

  if (currentIp !== sessionIp || currentUserAgent !== sessionUserAgent) {
    console.warn(`ALERTE : empreinte suspecte détectée pour ${username}`)

    logAudit(username, 'FRAUD', currentIp, currentUserAgent)

    req.session.destroy(() => {
      res.status(403).send('Session invalidée : empreinte de sécurité incohérente.')
    })

    return
  }

  next()
}

module.exports = checkFingerprint