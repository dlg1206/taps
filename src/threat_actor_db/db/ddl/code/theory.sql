-- Final collection of properties, (4/4)
CREATE TABLE theory
(
    theory_name VARCHAR(200) PRIMARY KEY NOT NULL,
    description TEXT,             -- description of the tag
    notes       TEXT DEFAULT NULL -- any misc. notes
);