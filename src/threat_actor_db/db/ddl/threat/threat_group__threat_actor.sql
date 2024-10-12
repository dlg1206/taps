-- Create threat_actor threat_group join table
CREATE TABLE IF NOT EXISTS threat_group__threat_actor
(
    group_id INT,
    actor_id INT,
    source   TEXT, -- URL source of data
    PRIMARY KEY (group_id, actor_id),
    FOREIGN KEY (group_id) REFERENCES threat_group (group_id),
    FOREIGN KEY (actor_id) REFERENCES threat_actor (actor_id)
);