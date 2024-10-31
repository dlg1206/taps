-- Create threat group table
-- "Groups" ie organizations, people, etc
CREATE TABLE threat_group
(
    group_name  VARCHAR(200) NOT NULL,
    description TEXT         NOT NULL, -- description of threat group
    notes       TEXT DEFAULT NULL      -- any misc. notes
);