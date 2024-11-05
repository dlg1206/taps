-- Create country table
-- Associated countries
CREATE TABLE country
(
    country_name VARCHAR(200) PRIMARY KEY NOT NULL,
    notes        TEXT DEFAULT NULL -- any misc. notes
);