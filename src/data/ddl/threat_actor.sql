-- Create threat actor table
CREATE TABLE IF NOT EXISTS threat_actor
(
    actor_id INT PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE
);