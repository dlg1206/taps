-- Attack campaign
CREATE TABLE campaign
(
    campaign_name VARCHAR(200) PRIMARY KEY,
    description   TEXT DEFAULT '',  -- description of campaign
    source        TEXT DEFAULT '',  -- source of data
    notes         TEXT DEFAULT NULL -- any misc. notes
);