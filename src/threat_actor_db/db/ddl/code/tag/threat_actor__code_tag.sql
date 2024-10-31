CREATE TABLE IF NOT EXISTS threat_actor__code_tag
(
    actor_name VARCHAR(200) NOT NULL,
    tag_name   VARCHAR(200) NOT NULL,
    PRIMARY KEY (actor_name, tag_name),
    FOREIGN KEY (actor_name) REFERENCES threat_actor (actor_name),
    FOREIGN KEY (tag_name) REFERENCES code_tag (tag_name)
);
