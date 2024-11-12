CREATE TABLE cve__code_tag
(
    cve_name CHAR(30),
    tag_id   INTEGER,
    PRIMARY KEY (cve_name, tag_id),
    FOREIGN KEY (cve_name) REFERENCES cve (cve_name),
    FOREIGN KEY (tag_id) REFERENCES code_tag (tag_id)
);
