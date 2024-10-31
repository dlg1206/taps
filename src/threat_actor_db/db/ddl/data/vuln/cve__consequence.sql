-- cve__consequence join table
CREATE TABLE IF NOT EXISTS cve__consequence
(
    cve_name         VARCHAR(200) NOT NULL,
    consequence_name VARCHAR(200) NOT NULL,
    sources          TEXT         NOT NULL, -- sources of data
    PRIMARY KEY (cve_name, consequence_name),
    FOREIGN KEY (cve_name) REFERENCES cve (cve_name),
    FOREIGN KEY (consequence_name) REFERENCES consquence (consequence_name)
);