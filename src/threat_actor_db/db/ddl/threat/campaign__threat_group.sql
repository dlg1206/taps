-- Create campaign threat_group join table
CREATE TABLE IF NOT EXISTS campaign__threat_group
(
    campaign_id INT,
    group_id    INT,
    source      TEXT, -- URL source of data
    PRIMARY KEY (campaign_id, group_id),
    FOREIGN KEY (campaign_id) REFERENCES campaign (campaign_id),
    FOREIGN KEY (group_id) REFERENCES threat_group (group_id)
);