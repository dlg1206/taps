-- threat_group__consequence join table
CREATE TABLE threat_group__consequence
(
    group_name       VARCHAR(200) NOT NULL,
    consequence_name VARCHAR(200) NOT NULL,
    sources          TEXT         NOT NULL, -- sources of data
    PRIMARY KEY (group_name, consequence_name),
    FOREIGN KEY (group_name) REFERENCES threat_group (group_name),
    FOREIGN KEY (consequence_name) REFERENCES consequence (consequence_name)
);