-- A tag of data
CREATE TABLE code_tag
(
    tag_name    VARCHAR(200) PRIMARY KEY NOT NULL,
    notes       TEXT DEFAULT NULL                  -- any misc. notes
);