CREATE TABLE consequence__code_tag
(
    consequence_name VARCHAR(200),
    tag_id           VARCHAR(200),
    PRIMARY KEY (consequence_name, tag_id),
    FOREIGN KEY (consequence_name) REFERENCES consequence (consequence_name),
    FOREIGN KEY (tag_id) REFERENCES code_tag (tag_id)
);
