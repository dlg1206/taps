-- Create threat_actor cve join table
CREATE TABLE IF NOT EXISTS threat_actor__cve
(
    actor_name VARCHAR(200) NOT NULL,
    cve_name   CHAR(30)     NOT NULL,
    sources    TEXT         NOT NULL,-- sources of data
    PRIMARY KEY (actor_name, cve_name),
    FOREIGN KEY (actor_name) REFERENCES threat_actor (actor_name),
    FOREIGN KEY (cve_name) REFERENCES cve (cve_name)
);