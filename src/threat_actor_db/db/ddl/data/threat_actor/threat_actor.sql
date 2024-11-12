-- Create threat actor table
-- "Tooling" - ie bots, malware, etc
CREATE TABLE threat_actor
(
    actor_name  VARCHAR(200) PRIMARY KEY NOT NULL,
    type        VARCHAR(200),-- botnet, ransomware, etc
    description TEXT DEFAULT '',-- description of threat actor
    sources     TEXT DEFAULT '',-- sources of data
    notes       TEXT DEFAULT '', -- any misc. notes
    FOREIGN KEY (type) REFERENCES threat_actor_type (type_name)
);