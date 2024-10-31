-- A tag of data
CREATE TABLE code_tag
(
    tag_name    VARCHAR(200) PRIMARY KEY NOT NULL,
    description TEXT                     NOT NULL, -- description of the tag
    notes       TEXT DEFAULT NULL                  -- any misc. notes
);