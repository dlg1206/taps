-- Intermediate collection of concepts, (2/4))
CREATE TABLE IF NOT EXISTS category
(
    category_name VARCHAR(200) PRIMARY KEY NOT NULL,
    description   TEXT                     NOT NULL, -- description of the tag
    notes         TEXT                               -- any misc. notes
);