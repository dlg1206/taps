-- cwe__technical_impact join table
CREATE TABLE IF NOT EXISTS cwe__technical_impact
(
    cwe_name    CHAR(10)     NOT NULL,
    impact_name VARCHAR(100) NOT NULL,
    sources     TEXT         NOT NULL,-- sources of data
    PRIMARY KEY (cwe_name, impact_name),
    FOREIGN KEY (cwe_name) REFERENCES cwe (cwe_name),
    FOREIGN KEY (impact_name) REFERENCES technical_impact (impact_name)
);