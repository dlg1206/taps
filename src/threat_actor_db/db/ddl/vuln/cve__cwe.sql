-- Create cve cwe join table
CREATE TABLE IF NOT EXISTS cve__cwe
(
    cve_id CHAR(30),
    cwe_id CHAR(10),
    source TEXT,
    PRIMARY KEY (cve_id, cwe_id),
    FOREIGN KEY (cve_id) REFERENCES cve (cve_id),
    FOREIGN KEY (cwe_id) REFERENCES cwe (cwe_id)
);