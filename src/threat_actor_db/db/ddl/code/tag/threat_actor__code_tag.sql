CREATE TABLE threat_actor__code_tag
(
    actor_name VARCHAR(200),
    tag_id     INTEGER,
    PRIMARY KEY (actor_name, tag_id),
    FOREIGN KEY (actor_name) REFERENCES threat_actor (actor_name),
    FOREIGN KEY (tag_id) REFERENCES code_tag (tag_id)
);
