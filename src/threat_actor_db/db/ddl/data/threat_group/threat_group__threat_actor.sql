-- Create threat_actor threat_group join table
CREATE TABLE threat_group__threat_actor
(
    group_name VARCHAR(200),
    actor_name VARCHAR(200),
    sources    TEXT, -- sources of data
    PRIMARY KEY (group_name, actor_name),
    FOREIGN KEY (group_name) REFERENCES threat_group (group_name),
    FOREIGN KEY (actor_name) REFERENCES threat_actor (actor_name)
);