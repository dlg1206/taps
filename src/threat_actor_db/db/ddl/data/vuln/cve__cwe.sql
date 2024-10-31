-- Create cve cwe join table
CREATE TABLE IF NOT EXISTS cve__cwe
(
    cve_name CHAR(30) NOT NULL,
    cwe_name CHAR(10) NOT NULL,
    sources  TEXT     NOT NULL,
    PRIMARY KEY (cve_name, cwe_name),
    FOREIGN KEY (cve_name) REFERENCES cve (cve_name),
    FOREIGN KEY (cwe_name) REFERENCES cwe (cwe_name)
);