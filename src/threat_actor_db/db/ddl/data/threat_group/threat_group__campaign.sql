-- Create campaign threat_group join table
CREATE TABLE IF NOT EXISTS threat_group__campaign
(
    group_name    VARCHAR(200) NOT NULL,
    campaign_name VARCHAR(200) NOT NULL,
    sources       TEXT         NOT NULL,-- sources of data
    PRIMARY KEY (campaign_name, group_name),
    FOREIGN KEY (group_name) REFERENCES threat_group (group_name),
    FOREIGN KEY (campaign_name) REFERENCES campaign (campaign_name)
);