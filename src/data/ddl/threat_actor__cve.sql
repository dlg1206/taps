-- Create threat_actor cve join table
CREATE TABLE IF NOT EXISTS threat_actor__cve
(
    actor_id INT,
    cve_id   CHAR(30),
    source   TEXT, -- URL source of data
    PRIMARY KEY (actor_id, cve_id),
    FOREIGN KEY (actor_id) REFERENCES threat_actor (actor_id),
    FOREIGN KEY (cve_id) REFERENCES cve (cve_id)
);