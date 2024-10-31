CREATE TABLE IF NOT EXISTS category__concept
(
    category_name VARCHAR(200) NOT NULL,
    concept_name  VARCHAR(200) NOT NULL,
    PRIMARY KEY (concept_name, category_name),
    FOREIGN KEY (category_name) REFERENCES category (category_name),
    FOREIGN KEY (concept_name) REFERENCES concept (concept_name)

);
