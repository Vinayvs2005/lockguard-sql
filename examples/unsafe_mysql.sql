-- Example MySQL migration with online DDL risks.
-- Run: lockguard check --dialect mysql examples/unsafe_mysql.sql

CREATE INDEX idx_users_email ON users (email);

ALTER TABLE users MODIFY COLUMN bio TEXT NOT NULL;

ALTER TABLE users ADD COLUMN country_code VARCHAR(2) NOT NULL ALGORITHM=COPY, LOCK=EXCLUSIVE;

RENAME TABLE legacy_sessions TO old_sessions;
