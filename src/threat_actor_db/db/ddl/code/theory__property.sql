CREATE TABLE IF NOT EXISTS theory__property
(
    theory_name   VARCHAR(200) NOT NULL,
    property_name VARCHAR(200) NOT NULL,


    PRIMARY KEY (property_name, theory_name),
    FOREIGN KEY (theory_name) REFERENCES theory (theory_name),
    FOREIGN KEY (property_name) REFERENCES property (property_name)


);
