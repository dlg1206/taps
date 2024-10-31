-- Attack campaign
CREATE TABLE campaign
(
    campaign_name VARCHAR(200) PRIMARY KEY NOT NULL,
    description   TEXT                     NOT NULL, -- description of campaign
    sources       TEXT                     NOT NULL, -- source of data
    notes         TEXT                               -- any misc. notes
);