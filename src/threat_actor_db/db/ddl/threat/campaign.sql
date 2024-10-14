-- Create campaign table
-- Attack campaigns
CREATE TABLE IF NOT EXISTS campaign
(
    campaign_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT UNIQUE NOT NULL
);