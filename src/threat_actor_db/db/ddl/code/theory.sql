-- Final collection of properties, (4/4)
CREATE TABLE theory
(
    theory_name VARCHAR(200) PRIMARY KEY NOT NULL,
    description TEXT DEFAULT '', -- description of the tag
    notes       TEXT DEFAULT ''  -- any misc. notes
);