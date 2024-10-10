-- Create kev_ranking table
CREATE TABLE IF NOT EXISTS kev_ranking
(
    ranking INT PRIMARY KEY,
    year INT,
    cwe_id int unique references cwe(cwe_id)

);
-- From https://cwe.mitre.org/top25/archive/2023/2023_kev_list.html
INSERT INTO kev_ranking VALUES (1, 2023, 416);
INSERT INTO kev_ranking VALUES (2, 2023, 122);
INSERT INTO kev_ranking VALUES (3, 2023, 787);
INSERT INTO kev_ranking VALUES (4, 2023, 20);
INSERT INTO kev_ranking VALUES (5, 2023, 78);
INSERT INTO kev_ranking VALUES (6, 2023, 502);
INSERT INTO kev_ranking VALUES (7, 2023, 918);
INSERT INTO kev_ranking VALUES (8, 2023, 843);
INSERT INTO kev_ranking VALUES (9, 2023, 22);
INSERT INTO kev_ranking VALUES (10, 2023, 306);
