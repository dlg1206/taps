-- Create alias table
CREATE TABLE IF NOT EXISTS threat_group__threat_group
(
    group_id       INT,
    group_alias_id INT,
    source         TEXT, -- URL source of data
    UNIQUE (group_id, group_id),
    FOREIGN KEY (group_id) REFERENCES threat_group (group_id),
    FOREIGN KEY (group_alias_id ) REFERENCES threat_group (group_id)
);