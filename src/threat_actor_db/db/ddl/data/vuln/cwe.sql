-- Create cwe table
CREATE TABLE cwe
(
    cwe_name    CHAR(10) PRIMARY KEY NOT NULL,
    status      CHAR(20),        -- mitre status for referring to this cwe
    description TEXT DEFAULT '', -- description of cwe
    source      TEXT DEFAULT '', -- sources of data
    notes       TEXT DEFAULT ''  -- any misc. notes

);