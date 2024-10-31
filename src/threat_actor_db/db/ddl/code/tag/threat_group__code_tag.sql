CREATE TABLE IF NOT EXISTS threat_group__code_tag
(
    group_name VARCHAR(200) NOT NULL,
    tag_name   VARCHAR(200) NOT NULL,
    PRIMARY KEY (group_name, tag_name),
    FOREIGN KEY (group_name) REFERENCES threat_group (group_name),
    FOREIGN KEY (tag_name) REFERENCES code_tag (tag_name)
);
