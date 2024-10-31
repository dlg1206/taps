-- Create threat_group cve join table
CREATE TABLE IF NOT EXISTS threat_group__cve
(
    group_name VARCHAR(200) NOT NULL,
    cve_name   CHAR(30)     NOT NULL,
    sources    TEXT         NOT NULL, -- sources of data
    PRIMARY KEY (group_name, cve_name),
    FOREIGN KEY (group_name) REFERENCES threat_group (group_name),
    FOREIGN KEY (cve_name) REFERENCES cve (cve_name)
);