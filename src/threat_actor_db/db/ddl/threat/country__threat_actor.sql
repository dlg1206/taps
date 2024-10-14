-- Create country__threat_actor join table
CREATE TABLE IF NOT EXISTS country__threat_actor
(
    country_id INT,
    actor_id   INT,
    source     TEXT, -- URL source of data
    PRIMARY KEY (country_id, actor_id),
    FOREIGN KEY (country_id) REFERENCES country (country_id),
    FOREIGN KEY (actor_id) REFERENCES threat_actor (actor_id)
);