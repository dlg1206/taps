-- Create country table
-- Associated countries
CREATE TABLE IF NOT EXISTS country
(
    country_name VARCHAR(200) PRIMARY KEY NOT NULL,
    notes        TEXT-- any misc. notes
);