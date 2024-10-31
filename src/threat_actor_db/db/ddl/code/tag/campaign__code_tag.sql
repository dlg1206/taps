CREATE TABLE IF NOT EXISTS campaign__code_tag
(
    campaign_name VARCHAR(200) NOT NULL,
    tag_name      VARCHAR(200) NOT NULL,
    PRIMARY KEY (campaign_name, tag_name),
    FOREIGN KEY (campaign_name) REFERENCES campaign (campaign_name),
    FOREIGN KEY (tag_name) REFERENCES code_tag (tag_name)
);
