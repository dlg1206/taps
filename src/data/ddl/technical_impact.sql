-- Create technical impact table
CREATE TABLE IF NOT EXISTS technical_impact
(
    impact_id INT PRIMARY KEY,
    technical_impact TEXT
);

INSERT OR IGNORE INTO technical_impact VALUES (1, 'Modify Memory'),
                                    (2, 'Execute Unauthorized Command or Code'),
                                    (3, 'Modify Files or Directory'),
                                    (4, 'Bypass Protection Mechanisms'),
                                    (5, 'Hide Activities'),
                                    (6, 'Gain Privilege or Assume Identity'),
                                    (7, 'Modify Application Data')

