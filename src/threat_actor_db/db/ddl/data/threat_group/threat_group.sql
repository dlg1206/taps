-- Create threat group table
-- "Groups" ie organizations, people, etc
CREATE TABLE threat_group
(
    group_name  VARCHAR(200) PRIMARY KEY,
    description TEXT DEFAULT '', -- description of threat group
    source      TEXT DEFAULT '', -- source of data
    notes       TEXT DEFAULT ''  -- any misc. notes
);