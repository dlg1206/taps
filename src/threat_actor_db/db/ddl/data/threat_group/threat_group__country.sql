-- Create country__threat_group join table
CREATE TABLE threat_group__country
(
    group_name   VARCHAR(200),
    country_name VARCHAR(200),
    source       TEXT, -- sources of data
    PRIMARY KEY (country_name, group_name),
    FOREIGN KEY (group_name) REFERENCES threat_group (group_name),
    FOREIGN KEY (country_name) REFERENCES country (country_name)
);