-- Create country__threat_actor join table
CREATE TABLE IF NOT EXISTS threat_actor__country
(
    actor_name   VARCHAR(200) NOT NULL,
    country_name VARCHAR(200) NOT NULL,
    sources      TEXT         NOT NULL, -- sources of data
    PRIMARY KEY (country_name, actor_name),
    FOREIGN KEY (actor_name) REFERENCES threat_actor (actor_name),
    FOREIGN KEY (country_name) REFERENCES country (country_name)
);