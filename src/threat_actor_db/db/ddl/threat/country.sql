-- Create country table
-- Associated countries
CREATE TABLE IF NOT EXISTS country
(
    country_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT UNIQUE NOT NULL
);