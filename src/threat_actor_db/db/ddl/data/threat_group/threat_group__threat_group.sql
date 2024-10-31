-- Create alias table
CREATE TABLE IF NOT EXISTS threat_group__threat_group
(
    group_name  VARCHAR(200) NOT NULL,
    group_alias VARCHAR(200) NOT NULL,
    sources     TEXT         NOT NULL, -- sources of data
    PRIMARY KEY (group_name, group_name),
    FOREIGN KEY (group_name) REFERENCES threat_group (group_name),
    FOREIGN KEY (group_alias) REFERENCES threat_group (group_name)
);