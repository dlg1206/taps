-- Create campaign__threat_actor join table
CREATE TABLE IF NOT EXISTS threat_actor__campaign
(
    actor_name    VARCHAR(200) NOT NULL,
    campaign_name VARCHAR(200) NOT NULL,
    sources       TEXT         NOT NULL, -- sources of data
    PRIMARY KEY (campaign_name, actor_name),
    FOREIGN KEY (actor_name) REFERENCES threat_actor (actor_name),
    FOREIGN KEY (campaign_name) REFERENCES campaign (campaign_name)

);