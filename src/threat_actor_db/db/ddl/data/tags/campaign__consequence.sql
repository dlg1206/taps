-- campaign__consequence join table
CREATE TABLE campaign__consequence
(
    campaign_name    VARCHAR(200),
    consequence_name VARCHAR(200),
    sources          TEXT, -- sources of data
    PRIMARY KEY (campaign_name, consequence_name),
    FOREIGN KEY (campaign_name) REFERENCES campaign (campaign_name),
    FOREIGN KEY (consequence_name) REFERENCES consequence (consequence_name)
);