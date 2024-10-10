-- Create cve table
CREATE TABLE IF NOT EXISTS cve
(
    cve_id       CHAR(30) PRIMARY KEY,
    searched_nvd INT DEFAULT 0 -- searched NVD for this CVE
);