-- Consequence of an action
CREATE TABLE IF NOT EXISTS consequence
(
    consequence_name VARCHAR(200) PRIMARY KEY NOT NULL,
    description      TEXT                     NOT NULL, -- description of consequence, ie loss of data, etc
    notes            TEXT                               -- any misc. notes
);