-- Create cve table
CREATE TABLE cve
(
    cve_name     CHAR(30) PRIMARY KEY NOT NULL,
    description  TEXT DEFAULT '', -- description of CVE
    sources      TEXT DEFAULT '', -- sources of data
    notes        TEXT DEFAULT '', -- any misc. notes
    searched_nvd INT  DEFAULT 0   -- searched NVD for this CVE
);