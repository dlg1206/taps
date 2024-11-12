CREATE TABLE threat_group__code_tag
(
    group_name VARCHAR(200),
    tag_id     INTEGER,
    PRIMARY KEY (group_name, tag_id),
    FOREIGN KEY (group_name) REFERENCES threat_group (group_name),
    FOREIGN KEY (tag_id) REFERENCES code_tag (tag_id)
);
