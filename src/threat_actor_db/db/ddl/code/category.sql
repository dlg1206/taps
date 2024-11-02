-- Intermediate collection of concepts, (2/4))
CREATE TABLE category
(
    category_name VARCHAR(200) PRIMARY KEY NOT NULL,
    description   TEXT,             -- description of the tag
    notes         TEXT DEFAULT NULL -- any misc. notes
);