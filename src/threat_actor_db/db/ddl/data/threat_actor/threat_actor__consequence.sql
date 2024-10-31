-- threat_actor__consequence join table
CREATE TABLE IF NOT EXISTS threat_actor__consequence
(
    actor_name       VARCHAR(200) NOT NULL,
    consequence_name VARCHAR(200) NOT NULL,
    sources          TEXT         NOT NULL, -- sources of data
    PRIMARY KEY (actor_name, consequence_name),
    FOREIGN KEY (actor_name) REFERENCES threat_actor (actor_name),
    FOREIGN KEY (consequence_name) REFERENCES consquence (consequence_name)
);