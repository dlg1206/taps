-- cwe__technical_impact join table
CREATE TABLE cwe__technical_impact
(
    cwe_name    CHAR(10),
    impact_name VARCHAR(100),
    source      TEXT,-- sources of data
    PRIMARY KEY (cwe_name, impact_name),
    FOREIGN KEY (cwe_name) REFERENCES cwe (cwe_name),
    FOREIGN KEY (impact_name) REFERENCES technical_impact (impact_name)
);