-- Create cwe table
CREATE TABLE cwe
(
    cwe_name    CHAR(10) PRIMARY KEY NOT NULL,
    status      CHAR(20),         -- mitre status for referring to this cwe
    description TEXT,             -- description of cwe
    sources     TEXT,             -- sources of data
    notes       TEXT DEFAULT NULL -- any misc. notes

);