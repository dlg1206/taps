--  Semi final collection of concepts, (3/4)
CREATE TABLE property
(
    property_name VARCHAR(200) PRIMARY KEY NOT NULL,
    description   TEXT,             -- description of the tag
    notes         TEXT DEFAULT NULL -- any misc. notes
);