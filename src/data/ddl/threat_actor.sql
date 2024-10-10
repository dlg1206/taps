-- Create threat actor table
CREATE TABLE IF NOT EXISTS threat_actor
(
    actor_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name     TEXT UNIQUE NOT NULL
);