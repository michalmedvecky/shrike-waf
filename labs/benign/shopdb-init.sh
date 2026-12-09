#!/bin/sh
# First start of the shop database (compose.yaml, service shopdb): a small
# synthetic shop schema for PostgREST and Hasura. Every row is generated
# here; nothing comes from real data.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
CREATE ROLE web_anon NOLOGIN;
CREATE ROLE authenticator NOINHERIT LOGIN PASSWORD '$AUTHENTICATOR_PASSWORD';
GRANT web_anon TO authenticator;

CREATE TABLE categories (
    id serial PRIMARY KEY,
    name text NOT NULL,
    slug text NOT NULL UNIQUE
);
CREATE TABLE products (
    id serial PRIMARY KEY,
    category_id int NOT NULL REFERENCES categories(id),
    name text NOT NULL,
    description text NOT NULL,
    price numeric(10,2) NOT NULL,
    stock int NOT NULL,
    tags text[] NOT NULL DEFAULT '{}',
    attributes jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE customers (
    id serial PRIMARY KEY,
    name text NOT NULL,
    email text NOT NULL,
    country text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE orders (
    id serial PRIMARY KEY,
    customer_id int NOT NULL REFERENCES customers(id),
    status text NOT NULL DEFAULT 'new',
    note text,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE order_items (
    id serial PRIMARY KEY,
    order_id int NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    product_id int NOT NULL REFERENCES products(id),
    quantity int NOT NULL CHECK (quantity > 0)
);
CREATE TABLE reviews (
    id serial PRIMARY KEY,
    product_id int NOT NULL REFERENCES products(id),
    author text NOT NULL,
    rating int NOT NULL CHECK (rating BETWEEN 1 AND 5),
    body text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO categories (name, slug)
SELECT c, lower(replace(c, ' ', '-'))
FROM unnest(ARRAY['Garden tools', 'Kitchen', 'Bicycles', 'Books', 'Board games',
                  'Camping', 'Office', 'Lighting', 'Audio', 'Tea and coffee']) AS c;

INSERT INTO products (category_id, name, description, price, stock, tags, attributes)
SELECT 1 + (i % 10),
       (ARRAY['Sturdy','Compact','Classic','Foldable','Bamboo','Steel','Retro','Quiet'])[1 + i % 8]
         || ' ' || (ARRAY['lamp','kettle','tent','notebook','speaker','grinder','rake','puzzle','bell','mug'])[1 + (i / 8) % 10]
         || ' ' || i,
       'Synthetic product ' || i || ' for the benign lab. Works indoors & outdoors; "best" for 2-4 people.',
       round((3 + (i * 37) % 400 + ((i * 13) % 100) / 100.0)::numeric, 2),
       (i * 7) % 120,
       ARRAY[(ARRAY['new','sale','eco','gift','bundle'])[1 + i % 5], (ARRAY['red','blue','green','black'])[1 + i % 4]],
       jsonb_build_object('weight_g', 100 + (i * 17) % 4000, 'colour', (ARRAY['red','blue','green','black'])[1 + i % 4],
                          'dimensions', jsonb_build_object('w', 5 + i % 40, 'h', 3 + i % 25))
FROM generate_series(1, 500) AS i;

INSERT INTO customers (name, email, country)
SELECT (ARRAY['Ada','Bruno','Chen','Dana','Emil','Fatima','Goran','Hana','Ines','Jonas','Kofi','Lena'])[1 + i % 12]
         || ' ' || (ARRAY['Novak','Schmidt','Garcia','Kowalski','Ito','Okafor','Dubois','Svoboda','Rossi'])[1 + (i / 12) % 9],
       'customer' || i || '@example.org',
       (ARRAY['CZ','DE','FR','JP','NG','BR','US','PL','IT','SK'])[1 + i % 10]
FROM generate_series(1, 300) AS i;

INSERT INTO orders (customer_id, status, note)
SELECT 1 + (i * 7) % 300, (ARRAY['new','paid','shipped','delivered','cancelled'])[1 + i % 5],
       CASE WHEN i % 4 = 0 THEN 'Please leave at the door, thanks!' END
FROM generate_series(1, 1000) AS i;

INSERT INTO order_items (order_id, product_id, quantity)
SELECT 1 + i % 1000, 1 + (i * 11) % 500, 1 + i % 4 FROM generate_series(1, 2500) AS i;

INSERT INTO reviews (product_id, author, rating, body)
SELECT 1 + (i * 3) % 500, 'reviewer' || (i % 90), 1 + i % 5,
       (ARRAY['Works as described.', 'Arrived late but OK.', 'Great value - would buy again!',
              'The lid doesn''t close properly :(', 'Five stars <3', 'Meh. 3/5.'])[1 + i % 6]
FROM generate_series(1, 1500) AS i;

-- The lab's anonymous API role may read everything and write orders and
-- reviews (a lab only: there is no authentication on purpose).
GRANT USAGE ON SCHEMA public TO web_anon;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO web_anon;
GRANT INSERT, UPDATE, DELETE ON orders, order_items, reviews TO web_anon;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO web_anon;
SQL
