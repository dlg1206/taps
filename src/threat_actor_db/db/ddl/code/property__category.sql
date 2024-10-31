CREATE TABLE IF NOT EXISTS property__category
(
    property_name VARCHAR(200) NOT NULL,
    category_name VARCHAR(200) NOT NULL,

    PRIMARY KEY (property_name, category_name),
    FOREIGN KEY (property_name) REFERENCES property (property_name),
    FOREIGN KEY (category_name) REFERENCES category (category_name)


);
