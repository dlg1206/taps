-- Create threat_group cve join table
CREATE TABLE threat_group__cve
(
    group_name VARCHAR(200),
    cve_name   CHAR(30),
    source     TEXT, -- sources of data
    PRIMARY KEY (group_name, cve_name),
    FOREIGN KEY (group_name) REFERENCES threat_group (group_name),
    FOREIGN KEY (cve_name) REFERENCES cve (cve_name)
);