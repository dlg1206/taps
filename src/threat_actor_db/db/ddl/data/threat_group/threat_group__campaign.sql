-- Create campaign threat_group join table
CREATE TABLE threat_group__campaign
(
    group_name    VARCHAR(200),
    campaign_name VARCHAR(200),
    source        TEXT,-- sources of data
    PRIMARY KEY (campaign_name, group_name),
    FOREIGN KEY (group_name) REFERENCES threat_group (group_name),
    FOREIGN KEY (campaign_name) REFERENCES campaign (campaign_name)
);