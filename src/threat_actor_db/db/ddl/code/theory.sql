-- Final collection of properties, (4/4)
CREATE TABLE IF NOT EXISTS theory
(
    theory_name VARCHAR(200) PRIMARY KEY NOT NULL,
    description TEXT                     NOT NULL, -- description of the tag
    notes       TEXT                               -- any misc. notes
);