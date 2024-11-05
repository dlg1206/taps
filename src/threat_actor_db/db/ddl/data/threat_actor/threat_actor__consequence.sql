-- threat_actor__consequence join table
CREATE TABLE threat_actor__consequence
(
    actor_name       VARCHAR(200),
    consequence_name VARCHAR(200),
    sources          TEXT, -- sources of data
    PRIMARY KEY (actor_name, consequence_name),
    FOREIGN KEY (actor_name) REFERENCES threat_actor (actor_name),
    FOREIGN KEY (consequence_name) REFERENCES consequence (consequence_name)
);