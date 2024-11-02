-- Create cve table
CREATE TABLE cve
(
    cve_name     CHAR(30) PRIMARY KEY NOT NULL,
    description  TEXT,              -- description of CVE
    sources      TEXT,              -- sources of data
    notes        TEXT DEFAULT NULL, -- any misc. notes
    searched_nvd INT  DEFAULT 0     -- searched NVD for this CVE
);