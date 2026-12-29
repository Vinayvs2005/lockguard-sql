-- Example zero-downtime PostgreSQL migration that passes lockguard-sql with 0/100 (SAFE).
-- Run: lockguard check examples/safe_postgres.sql

SET lock_timeout = '2s';
SET statement_timeout = '30s';

-- Nullable expand column (instant metadata-only operation)
ALTER TABLE orders ADD COLUMN tracking_code text;

-- Non-blocking constraint validation
ALTER TABLE orders ADD CONSTRAINT fk_orders_customer
    FOREIGN KEY (customer_id) REFERENCES customers(id) NOT VALID;

-- Validate existing rows with SHARE UPDATE EXCLUSIVE (does not block reads/writes)
ALTER TABLE orders VALIDATE CONSTRAINT fk_orders_customer;

-- Concurrent index build (must run outside transaction block)
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_tracking_code
    ON orders (tracking_code);

-- Intentional lock on tiny static lookup table documented with inline suppression
-- lockguard: ignore LG001 reason: lookup table has < 50 rows
CREATE INDEX idx_currencies_iso ON currencies (iso_code);
