-- campaign__consequence join table
CREATE TABLE IF NOT EXISTS campaign__consequence
(
    campaign_name    VARCHAR(200) NOT NULL,
    consequence_name VARCHAR(200) NOT NULL,
    sources          TEXT         NOT NULL, -- sources of data
    PRIMARY KEY (campaign_name, consequence_name),
    FOREIGN KEY (campaign_name) REFERENCES campaign (campaign_name),
    FOREIGN KEY (consequence_name) REFERENCES consquence (consequence_name)
);