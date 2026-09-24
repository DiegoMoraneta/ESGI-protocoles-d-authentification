// Logger pour les actions de connexion (bonus 3 du tp 2)
const db = require('./db')

const logAudit = (username, action, ipAddress, userAgent) => {
  db.prepare(`
    INSERT INTO connexions_audit (username, action, ip_address, user_agent)
    VALUES (?, ?, ?, ?)
  `).run(username, action, ipAddress, userAgent)
}

module.exports = logAudit