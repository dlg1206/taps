-- Create cwe_ranking table
CREATE TABLE IF NOT EXISTS cwe_ranking
(
    ranking INT PRIMARY KEY,
    year INT,
    cwe_id int unique references cwe(cwe_id)
);
-- From https://cwe.mitre.org/top25/archive/2023/2023_top25_list.html#top25list
INSERT INTO cwe_ranking VALUES (1, 2023, 787);
INSERT INTO cwe_ranking VALUES (2, 2023, 79);
INSERT INTO cwe_ranking VALUES (3, 2023, 89);
INSERT INTO cwe_ranking VALUES (4, 2023, 416);
INSERT INTO cwe_ranking VALUES (5, 2023, 78);
INSERT INTO cwe_ranking VALUES (6, 2023, 20);
INSERT INTO cwe_ranking VALUES (7, 2023, 125);
INSERT INTO cwe_ranking VALUES (8, 2023, 22);
INSERT INTO cwe_ranking VALUES (9, 2023, 352);
INSERT INTO cwe_ranking VALUES (10, 2023, 434);
INSERT INTO cwe_ranking VALUES (11, 2023, 862);
INSERT INTO cwe_ranking VALUES (12, 2023, 476);
INSERT INTO cwe_ranking VALUES (13, 2023, 287);
INSERT INTO cwe_ranking VALUES (14, 2023, 190);
INSERT INTO cwe_ranking VALUES (15, 2023, 502);
INSERT INTO cwe_ranking VALUES (16, 2023, 77);
INSERT INTO cwe_ranking VALUES (17, 2023, 119);
INSERT INTO cwe_ranking VALUES (18, 2023, 798);
INSERT INTO cwe_ranking VALUES (19, 2023, 918);
INSERT INTO cwe_ranking VALUES (20, 2023, 306);
INSERT INTO cwe_ranking VALUES (21, 2023, 362);
INSERT INTO cwe_ranking VALUES (22, 2023, 269);
INSERT INTO cwe_ranking VALUES (23, 2023, 94);
INSERT INTO cwe_ranking VALUES (24, 2023, 863);
INSERT INTO cwe_ranking VALUES (25, 2023, 276);
