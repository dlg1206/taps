-- A tag of data
CREATE TABLE IF NOT EXISTS code_tag
(
    tag_name    VARCHAR(200) PRIMARY KEY NOT NULL,
    description TEXT                     NOT NULL, -- description of the tag
    notes       TEXT                               -- any misc. notes
);