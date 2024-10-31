-- A general concept or theme, (1/4)
CREATE TABLE IF NOT EXISTS concept
(
    concept_name VARCHAR(200) PRIMARY KEY NOT NULL,
    description  TEXT                     NOT NULL, -- description of the tag
    notes        TEXT                               -- any misc. notes
);