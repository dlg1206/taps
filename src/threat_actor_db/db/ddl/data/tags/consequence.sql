-- Consequence of an action
CREATE TABLE consequence
(
    consequence_name VARCHAR(200) PRIMARY KEY NOT NULL,
    description      TEXT,             -- description of consequence, ie loss of data, etc
    notes            TEXT DEFAULT NULL -- any misc. notes
);