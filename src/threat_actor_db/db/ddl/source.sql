-- Table with all source urls
CREATE TABLE source
(
    source_id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_a  TEXT,                  -- entity A
    entity_b  TEXT,                  -- entity B
    url       TEXT,
    notes     TEXT DEFAULT '',       -- any misc. notes
    UNIQUE (entity_a, entity_b, url) -- ensure not duplicate (a, b, c) / (b, a, c) unless url changes
);