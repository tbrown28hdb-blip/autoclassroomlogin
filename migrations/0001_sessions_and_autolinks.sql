-- Apply this migration to the existing autoclassroom D1 database before deploying the updated API.
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

ALTER TABLE users ADD COLUMN autolinks_enabled INTEGER NOT NULL DEFAULT 1;
