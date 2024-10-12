-- Create threat_group cve join table
CREATE TABLE IF NOT EXISTS threat_group__cve
(
    group_id INT,
    cve_id   CHAR(30),
    source   TEXT, -- URL source of data
    PRIMARY KEY (group_id, cve_id),
    FOREIGN KEY (group_id) REFERENCES threat_group (group_id),
    FOREIGN KEY (cve_id) REFERENCES cve (cve_id)
);