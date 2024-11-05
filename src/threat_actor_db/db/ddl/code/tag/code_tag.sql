-- A tag of data
CREATE TABLE code_tag
(
    tag_name VARCHAR(200),
    source   TEXT,
    notes    TEXT DEFAULT NULL, -- any misc. notes
    PRIMARY KEY (tag_name, source)
);