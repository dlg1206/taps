--  Semi final collection of concepts, (3/4)
CREATE TABLE property
(
    property_name VARCHAR(200) PRIMARY KEY,
    description   TEXT DEFAULT '', -- description of the tag
    notes         TEXT DEFAULT ''  -- any misc. notes
);