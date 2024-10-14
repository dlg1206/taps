-- Create campaign country join table
CREATE TABLE IF NOT EXISTS campaign__country
(
    campaign_id INT,
    country_id  INT,
    source      TEXT, -- URL source of data
    PRIMARY KEY (campaign_id, country_id),
    FOREIGN KEY (campaign_id) REFERENCES campaign (campaign_id),
    FOREIGN KEY (country_id) REFERENCES country (country_id)
);