-- Create cwe_ranking table
CREATE TABLE IF NOT EXISTS cwe_ranking
(
    ranking INT PRIMARY KEY,
    year INT,
    cwe_id CHAR(10) references cwe(cwe_id)
);
-- From https://cwe.mitre.org/top25/archive/2023/2023_top25_list.html#top25list
INSERT OR IGNORE INTO cwe_ranking VALUES (1, 2023, 'CWE-787'),
                               (2, 2023, 'CWE-79'),
                               (3, 2023, 'CWE-89'),
                               (4, 2023, 'CWE-416'),
                               (5, 2023, 'CWE-78'),
                               (6, 2023, 'CWE-20'),
                               (7, 2023, 'CWE-125'),
                               (8, 2023, 'CWE-22'),
                               (9, 2023, 'CWE-352'),
                               (10, 2023, 'CWE-434'),
                               (11, 2023, 'CWE-862'),
                               (12, 2023, 'CWE-476'),
                               (13, 2023, 'CWE-287'),
                               (14, 2023, 'CWE-190'),
                               (15, 2023, 'CWE-502'),
                               (16, 2023, 'CWE-77'),
                               (17, 2023, 'CWE-119'),
                               (18, 2023, 'CWE-798'),
                               (19, 2023, 'CWE-918'),
                               (20, 2023, 'CWE-306'),
                               (21, 2023, 'CWE-362'),
                               (22, 2023, 'CWE-269'),
                               (23, 2023, 'CWE-94'),
                               (24, 2023, 'CWE-863'),
                               (25, 2023, 'CWE-276');
