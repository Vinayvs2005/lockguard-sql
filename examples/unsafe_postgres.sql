-- Example PostgreSQL migration with real production outage traps.
-- Run: lockguard check examples/unsafe_postgres.sql
-- Fix: lockguard rewrite examples/unsafe_postgres.sql

CREATE INDEX idx_orders_user_id ON orders (user_id);

ALTER TABLE orders ADD COLUMN tracking_code text NOT NULL;

ALTER TABLE orders ADD COLUMN created_token uuid DEFAULT gen_random_uuid();

ALTER TABLE orders ADD CONSTRAINT fk_orders_customer FOREIGN KEY (customer_id) REFERENCES customers(id);

ALTER TABLE orders ALTER COLUMN amount TYPE numeric(14, 4);

ALTER TABLE orders ALTER COLUMN currency SET NOT NULL;

ALTER TABLE orders RENAME COLUMN total_cents TO amount_cents;

UPDATE orders SET status = 'archived';

-- +goose Down
DROP TABLE orders;
