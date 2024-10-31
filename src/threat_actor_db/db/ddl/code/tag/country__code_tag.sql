CREATE TABLE IF NOT EXISTS country__code_tag
(
    country_name VARCHAR(200) NOT NULL,
    tag_name     VARCHAR(200) NOT NULL,
    PRIMARY KEY (country_name, tag_name),
    FOREIGN KEY (country_name) REFERENCES country (country_name),
    FOREIGN KEY (tag_name) REFERENCES code_tag (tag_name)
);
