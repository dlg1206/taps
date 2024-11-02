-- Attack campaign
CREATE TABLE campaign
(
    campaign_name VARCHAR(200) PRIMARY KEY NOT NULL,
    description   TEXT,             -- description of campaign
    sources       TEXT,             -- source of data
    notes         TEXT DEFAULT NULL -- any misc. notes
);