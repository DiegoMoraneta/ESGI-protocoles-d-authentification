const Database = require('better-sqlite3');
const db = new Database('database.db');

// Création de la table avec `username` UNIQUE
db.prepare(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password_hash TEXT
  )
`).run();

db.prepare(`
  CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    content TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  )
`).run()

db.prepare(`
  CREATE TABLE IF NOT EXISTS refresh_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT UNIQUE NOT NULL,
    user_id INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )
`).run()

// DB pour le bonus 3 du tp 2
db.prepare(`
  CREATE TABLE IF NOT EXISTS connexions_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('LOGIN', 'LOGOUT', 'FRAUD')),
    ip_address TEXT,
    user_agent TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
  )
`).run()

// Migration : colonnes 2FA ajoutées si elles n'existent pas encore
const userColumns = db.prepare('PRAGMA table_info(users)').all().map(col => col.name)

if (!userColumns.includes('two_factor_secret')) {
  db.prepare('ALTER TABLE users ADD COLUMN two_factor_secret TEXT').run()
}

if (!userColumns.includes('two_factor_enabled')) {
  db.prepare('ALTER TABLE users ADD COLUMN two_factor_enabled INTEGER NOT NULL DEFAULT 0').run()
}

// TP5 : colonnes pour les fournisseurs OAuth (idempotent)
const oauthColumns = db.prepare('PRAGMA table_info(users)').all().map(col => col.name)

if (!oauthColumns.includes('provider')) {
  db.prepare('ALTER TABLE users ADD COLUMN provider TEXT').run()
}
if (!oauthColumns.includes('provider_id')) {
  db.prepare('ALTER TABLE users ADD COLUMN provider_id TEXT').run()
}
if (!oauthColumns.includes('email')) {
  db.prepare('ALTER TABLE users ADD COLUMN email TEXT').run()
}

// Le couple (provider, provider_id) identifie un utilisateur OAuth.
// Le 12345 de GitHub et le 12345 de Facebook sont donc deux lignes différentes.
db.prepare(`
  CREATE UNIQUE INDEX IF NOT EXISTS idx_users_provider
  ON users (provider, provider_id)
`).run()

module.exports = db;