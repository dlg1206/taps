-- A general concept or theme, (1/4)
CREATE TABLE concept
(
    concept_name VARCHAR(200) PRIMARY KEY NOT NULL,
    description  TEXT                     NOT NULL, -- description of the tag
    notes        TEXT DEFAULT NULL                  -- any misc. notes
);