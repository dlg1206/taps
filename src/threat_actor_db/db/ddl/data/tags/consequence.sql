-- Consequence of an action
CREATE TABLE consequence
(
    consequence_name VARCHAR(200) PRIMARY KEY NOT NULL,
    description      TEXT DEFAULT '', -- description of consequence, ie loss of data, etc
    notes            TEXT DEFAULT ''  -- any misc. notes
);