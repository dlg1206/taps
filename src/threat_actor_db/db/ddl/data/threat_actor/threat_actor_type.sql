CREATE TABLE threat_actor_type
(
    type_name   VARCHAR(200) PRIMARY KEY NOT NULL, -- botnet, ransomware, etc
    description TEXT DEFAULT '',                   -- description of actor type
    notes       TEXT DEFAULT NULL-- any misc. notes
);