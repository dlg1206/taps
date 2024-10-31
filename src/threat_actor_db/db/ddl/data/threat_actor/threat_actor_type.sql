CREATE TABLE IF NOT EXISTS threat_actor_type
(
    type_name   VARCHAR(200) PRIMARY KEY NOT NULL, -- botnet, ransomware, etc
    description TEXT                     NOT NULL, -- description of actor type
    notes       TEXT-- any misc. notes
);