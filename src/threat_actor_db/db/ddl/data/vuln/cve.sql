-- Create cve table
CREATE TABLE IF NOT EXISTS cve
(
    cve_name     CHAR(30) PRIMARY KEY NOT NULL,
    description  TEXT                 NOT NULL, -- description of CVE
    sources      TEXT                 NOT NULL,-- sources of data
    notes        TEXT,-- any misc. notes
    searched_nvd INT DEFAULT 0                  -- searched NVD for this CVE
);