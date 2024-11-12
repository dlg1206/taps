CREATE TABLE cwe__code_tag
(
    cwe_name CHAR(10),
    tag_id   INTEGER,
    PRIMARY KEY (cwe_name, tag_id),
    FOREIGN KEY (cwe_name) REFERENCES cwe (cwe_name),
    FOREIGN KEY (tag_id) REFERENCES code_tag (tag_id)
);
