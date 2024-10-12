-- Create threat group table
-- "Groups" ie organizations, people, etc
CREATE TABLE IF NOT EXISTS threat_group
(
    group_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name     TEXT UNIQUE NOT NULL
);