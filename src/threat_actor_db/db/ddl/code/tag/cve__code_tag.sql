CREATE TABLE IF NOT EXISTS cve__code_tag
(
    cve_name CHAR(30)     NOT NULL,
    tag_name VARCHAR(200) NOT NULL,
    PRIMARY KEY (cve_name, tag_name),
    FOREIGN KEY (cve_name) REFERENCES cve (cve_name),
    FOREIGN KEY (tag_name) REFERENCES code_tag (tag_name)
);
