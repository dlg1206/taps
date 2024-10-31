-- Create cwe table
CREATE TABLE cwe
(
    cwe_name    CHAR(10) PRIMARY KEY NOT NULL,
    status      CHAR(20)             NOT NULL, -- mitre status for referring to this cwe
    description TEXT                 NOT NULL, -- description of cwe
    sources     TEXT                 NOT NULL, -- sources of data
    notes       TEXT DEFAULT NULL              -- any misc. notes

);