-- Create cwe_ranking table
CREATE TABLE IF NOT EXISTS cwe_ranking
(
    cwe INT PRIMARY KEY,
    year INT,
    ranking INT
);
-- From https://cwe.mitre.org/top25/archive/2023/2023_top25_list.html#top25list
INSERT INTO cwe_ranking VALUES (787, 2023, 1);
INSERT INTO cwe_ranking VALUES (79, 2023, 2);
INSERT INTO cwe_ranking VALUES (89, 2023, 3);
INSERT INTO cwe_ranking VALUES (416, 2023, 4);
INSERT INTO cwe_ranking VALUES (78, 2023, 5);
INSERT INTO cwe_ranking VALUES (20, 2023, 6);
INSERT INTO cwe_ranking VALUES (125, 2023, 7);
INSERT INTO cwe_ranking VALUES (22, 2023, 8);
INSERT INTO cwe_ranking VALUES (352, 2023, 9);
INSERT INTO cwe_ranking VALUES (434, 2023, 10);
INSERT INTO cwe_ranking VALUES (862, 2023, 11);
INSERT INTO cwe_ranking VALUES (476, 2023, 12);
INSERT INTO cwe_ranking VALUES (287, 2023, 13);
INSERT INTO cwe_ranking VALUES (190, 2023, 14);
INSERT INTO cwe_ranking VALUES (502, 2023, 15);
INSERT INTO cwe_ranking VALUES (77, 2023, 16);
INSERT INTO cwe_ranking VALUES (119, 2023, 17);
INSERT INTO cwe_ranking VALUES (798, 2023, 18);
INSERT INTO cwe_ranking VALUES (918, 2023, 19);
INSERT INTO cwe_ranking VALUES (306, 2023, 20);
INSERT INTO cwe_ranking VALUES (362, 2023, 21);
INSERT INTO cwe_ranking VALUES (269, 2023, 22);
INSERT INTO cwe_ranking VALUES (94, 2023, 23);
INSERT INTO cwe_ranking VALUES (863, 2023, 24);
INSERT INTO cwe_ranking VALUES (276, 2023, 25);