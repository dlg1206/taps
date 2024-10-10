-- Create kev_ranking table
CREATE TABLE IF NOT EXISTS kev_ranking
(
    ranking INT PRIMARY KEY,
    year INT,
    cwe_id int references cwe(cwe_id)
);
-- From https://cwe.mitre.org/top25/archive/2023/2023_kev_list.html
INSERT OR IGNORE INTO kev_ranking VALUES (1, 2023, 'CWE-416'),
                               (2, 2023, 'CWE-122'),
                               (3, 2023, 'CWE-787'),
                               (4, 2023, 'CWE-20'),
                               (5, 2023, 'CWE-78'),
                               (6, 2023, 'CWE-502'),
                               (7, 2023, 'CWE-918'),
                               (8, 2023, 'CWE-843'),
                               (9, 2023, 'CWE-22'),
                               (10, 2023, 'CWE-306');
