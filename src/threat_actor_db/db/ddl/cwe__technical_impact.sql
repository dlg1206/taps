-- Create cwe technical_impact join table
CREATE TABLE IF NOT EXISTS cwe__technical_impact
(
    cwe_id    CHAR(10),
    impact_id INT,
    PRIMARY KEY (cwe_id, impact_id),
    FOREIGN KEY (cwe_id) REFERENCES cwe (cwe_id),
    FOREIGN KEY (impact_id) REFERENCES technical_impact (impact_id)
);