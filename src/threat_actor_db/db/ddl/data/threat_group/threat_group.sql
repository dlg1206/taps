-- Create threat group table
-- "Groups" ie organizations, people, etc
CREATE TABLE threat_group
(
    group_name  VARCHAR(200) PRIMARY KEY NOT NULL,
    description TEXT DEFAULT '', -- description of threat group
    sources     TEXT DEFAULT '', -- sources of data
    notes       TEXT DEFAULT ''  -- any misc. notes
);