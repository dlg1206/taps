CREATE TABLE technical_impact__code_tag
(
    impact_name VARCHAR(200),
    tag_id      INTEGER,
    PRIMARY KEY (impact_name, tag_id),
    FOREIGN KEY (impact_name) REFERENCES technical_impact (impact_name),
    FOREIGN KEY (tag_id) REFERENCES code_tag (tag_id)
);
