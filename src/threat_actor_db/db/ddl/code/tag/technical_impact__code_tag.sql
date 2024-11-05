CREATE TABLE technical_impact__code_tag
(
    impact_name VARCHAR(200),
    tag_name    VARCHAR(200),
    PRIMARY KEY (impact_name, tag_name),
    FOREIGN KEY (impact_name) REFERENCES technical_impact (impact_name),
    FOREIGN KEY (tag_name) REFERENCES code_tag (tag_name)
);
