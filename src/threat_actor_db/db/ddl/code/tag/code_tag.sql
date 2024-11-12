-- A tag of data
CREATE TABLE code_tag
(
    tag_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    tag_name VARCHAR(200),
    excerpt  TEXT DEFAULT '',
    source   TEXT DEFAULT '',
    notes    TEXT DEFAULT '', -- any misc. notes
    UNIQUE (tag_name, excerpt)
);