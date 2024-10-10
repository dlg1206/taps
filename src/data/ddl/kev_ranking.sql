-- Create cwe_ranking table
CREATE TABLE IF NOT EXISTS kev_ranking
(
    cwe INT PRIMARY KEY,
    year INT,
    ranking INT
);
-- From https://cwe.mitre.org/top25/archive/2023/2023_kev_list.html
INSERT INTO kev_ranking VALUES (416, 2023, 1);
INSERT INTO kev_ranking VALUES (122, 2023, 2);
INSERT INTO kev_ranking VALUES (787, 2023, 3);
INSERT INTO kev_ranking VALUES (20, 2023, 4);
INSERT INTO kev_ranking VALUES (78, 2023, 5);
INSERT INTO kev_ranking VALUES (502, 2023, 6);
INSERT INTO kev_ranking VALUES (918, 2023, 7);
INSERT INTO kev_ranking VALUES (843, 2023, 8);
INSERT INTO kev_ranking VALUES (22, 2023, 9);
INSERT INTO kev_ranking VALUES (306, 2023, 10);