-- Create cwe_ranking table
CREATE TABLE IF NOT EXISTS cwe_ranking
(
    ranking INT PRIMARY KEY,
    year INT,
    cwe_id int references cwe(cwe_id)
);
-- From https://cwe.mitre.org/top25/archive/2023/2023_top25_list.html#top25list
INSERT INTO cwe_ranking VALUES (1, 2023, 787),
                               (2, 2023, 79),
                               (3, 2023, 89),
                               (4, 2023, 416),
                               (5, 2023, 78),
                               (6, 2023, 20),
                               (7, 2023, 125),
                               (8, 2023, 22),
                               (9, 2023, 352),
                               (10, 2023, 434),
                               (11, 2023, 862),
                               (12, 2023, 476),
                               (13, 2023, 287),
                               (14, 2023, 190),
                               (15, 2023, 502),
                               (16, 2023, 77),
                               (17, 2023, 119),
                               (18, 2023, 798),
                               (19, 2023, 918),
                               (20, 2023, 306),
                               (21, 2023, 362),
                               (22, 2023, 269),
                               (23, 2023, 94),
                               (24, 2023, 863),
                               (25, 2023, 276);
