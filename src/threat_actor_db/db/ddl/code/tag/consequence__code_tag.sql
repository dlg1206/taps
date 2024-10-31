CREATE TABLE IF NOT EXISTS consequence__code_tag
(
    consequence_name VARCHAR(200) NOT NULL,
    tag_name         VARCHAR(200) NOT NULL,
    PRIMARY KEY (consequence_name, tag_name),
    FOREIGN KEY (consequence_name) REFERENCES consequence (consequence_name),
    FOREIGN KEY (tag_name) REFERENCES code_tag (tag_name)
);
