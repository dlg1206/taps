-- A tag of data
CREATE TABLE code_tag
(
    tag_name VARCHAR(200),
    excerpt  TEXT DEFAULT '',
    source   TEXT DEFAULT '',
    notes    TEXT DEFAULT '', -- any misc. notes
    PRIMARY KEY (tag_name, source)
);