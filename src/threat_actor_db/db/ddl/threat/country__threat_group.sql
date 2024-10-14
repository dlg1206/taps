-- Create country__threat_group join table
CREATE TABLE IF NOT EXISTS country__threat_group
(
    country_id INT,
    group_id   INT,
    source     TEXT, -- URL source of data
    PRIMARY KEY (country_id, group_id),
    FOREIGN KEY (country_id) REFERENCES country (country_id),
    FOREIGN KEY (group_id) REFERENCES threat_group (group_id)
);