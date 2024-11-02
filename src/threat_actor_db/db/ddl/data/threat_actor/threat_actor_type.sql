CREATE TABLE threat_actor_type
(
    type_name   VARCHAR(200) PRIMARY KEY NOT NULL, -- botnet, ransomware, etc
    description TEXT,                              -- description of actor type
    notes       TEXT-- any misc. notes
);