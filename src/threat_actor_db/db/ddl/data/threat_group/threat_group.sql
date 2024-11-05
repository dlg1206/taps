-- Create threat group table
-- "Groups" ie organizations, people, etc
CREATE TABLE threat_group
(
    group_name  VARCHAR(200) PRIMARY KEY NOT NULL,
    description TEXT,             -- description of threat group
    sources     TEXT,             -- sources of data
    notes       TEXT DEFAULT NULL -- any misc. notes
);