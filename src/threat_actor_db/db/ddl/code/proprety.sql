--  Semi final collection of concepts, (3/4)
CREATE TABLE IF NOT EXISTS property
(
    property_name VARCHAR(200) PRIMARY KEY NOT NULL,
    description   TEXT                     NOT NULL, -- description of the tag
    notes         TEXT                               -- any misc. notes
);