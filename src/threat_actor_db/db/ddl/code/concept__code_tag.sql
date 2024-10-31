CREATE TABLE IF NOT EXISTS concept__code_tag
(
    concept_name VARCHAR(200) NOT NULL,
    tag_name     VARCHAR(200) NOT NULL,
    PRIMARY KEY (concept_name, tag_name),
    FOREIGN KEY (concept_name) REFERENCES concept (concept_name),
    FOREIGN KEY (tag_name) REFERENCES code_tag (tag_name)
);
