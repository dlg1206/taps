-- Create country table
-- Associated countries
CREATE TABLE country
(
    country_name VARCHAR(200) PRIMARY KEY,
    notes        TEXT DEFAULT '' -- any misc. notes
);