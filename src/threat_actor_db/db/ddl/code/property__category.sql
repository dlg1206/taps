CREATE TABLE property__category
(
    property_name VARCHAR(200),
    category_name VARCHAR(200),

    PRIMARY KEY (property_name, category_name),
    FOREIGN KEY (property_name) REFERENCES property (property_name),
    FOREIGN KEY (category_name) REFERENCES category (category_name)


);
