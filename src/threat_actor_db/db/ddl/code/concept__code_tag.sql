CREATE TABLE concept__code_tag
(
    concept_name VARCHAR(200),
    tag_id       INTEGER,
    PRIMARY KEY (concept_name, tag_id),
    FOREIGN KEY (concept_name) REFERENCES concept (concept_name),
    FOREIGN KEY (tag_id) REFERENCES code_tag (tag_id)
);
