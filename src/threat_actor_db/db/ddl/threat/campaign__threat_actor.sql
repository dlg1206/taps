-- Create campaign__threat_actor join table
CREATE TABLE IF NOT EXISTS campaign__threat_actor
(
    campaign_id INT,
    actor_id    INT,
    source      TEXT, -- URL source of data
    PRIMARY KEY (campaign_id, actor_id),
    FOREIGN KEY (campaign_id) REFERENCES campaign (campaign_id),
    FOREIGN KEY (actor_id) REFERENCES threat_actor (actor_id)
);