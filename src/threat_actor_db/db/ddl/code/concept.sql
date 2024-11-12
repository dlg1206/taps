-- A general concept or theme, (1/4)
CREATE TABLE concept
(
    concept_name VARCHAR(200) PRIMARY KEY,
    description  TEXT DEFAULT '', -- description of the tag
    notes        TEXT DEFAULT ''  -- any misc. notes
);