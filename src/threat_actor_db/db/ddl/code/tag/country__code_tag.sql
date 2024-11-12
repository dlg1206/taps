CREATE TABLE country__code_tag
(
    country_name VARCHAR(200),
    tag_id       INTEGER,
    PRIMARY KEY (country_name, tag_id),
    FOREIGN KEY (country_name) REFERENCES country (country_name),
    FOREIGN KEY (tag_id) REFERENCES code_tag (tag_id)
);
