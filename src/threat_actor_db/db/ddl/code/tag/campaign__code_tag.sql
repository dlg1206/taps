CREATE TABLE campaign__code_tag
(
    campaign_name VARCHAR(200),
    tag_id        INTEGER,
    PRIMARY KEY (campaign_name, tag_id),
    FOREIGN KEY (campaign_name) REFERENCES campaign (campaign_name),
    FOREIGN KEY (tag_id) REFERENCES code_tag (tag_id)
);
