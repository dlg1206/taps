CREATE TABLE cwe__code_tag
(
    cwe_name CHAR(10),
    tag_name VARCHAR(200),
    PRIMARY KEY (cwe_name, tag_name),
    FOREIGN KEY (cwe_name) REFERENCES cwe (cwe_name),
    FOREIGN KEY (tag_name) REFERENCES code_tag (tag_name)
);
