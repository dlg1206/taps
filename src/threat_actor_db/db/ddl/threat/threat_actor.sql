-- Create threat actor table
-- "Tooling" - ie bots, malware, etc
CREATE TABLE IF NOT EXISTS threat_actor
(
    actor_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name     TEXT UNIQUE NOT NULL,
    class    TEXT
);