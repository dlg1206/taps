-- Create campaign country join table
CREATE TABLE IF NOT EXISTS campaign__country
(
    campaign_name VARCHAR(200) NOT NULL,
    country_name  VARCHAR(200) NOT NULL,
    sources       TEXT         NOT NULL,-- sources of data
    PRIMARY KEY (campaign_name, country_name),
    FOREIGN KEY (campaign_name) REFERENCES campaign (campaign_name),
    FOREIGN KEY (country_name) REFERENCES country (country_name)
);
