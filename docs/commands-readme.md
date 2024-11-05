# Threat Database Commands

> Development commands for creating datasets

## Quickstart Guide

### Docker (Recommended)

1. Build Image

```bash
docker build -t threat_db .
```

2. Run the container

```bash
docker run --rm -v <path/to/db_root>:/data threat_db <commands>
```

`db_root` is the directory to save the database files to and load from data sources

### Locally

> This will install the python module locally

1. Change to [`src`](src) directory

```bash
cd src
```

2. Create virtual python environment

```bash
python3 -m venv venv 
```

3. Install the required dependencies

```bash
pip install . 
```

4. Run module

```bash
python3 threat_actor_db <path/to/db_file> <commands>
```

## Commands

```
usage: threat_actor_db [-h] [-l <log level>] [-s] <database file> {create,update,load,server} ...

Database threat actors associated CVEs

positional arguments:
  <database file>       Path to database file to create or use
  {create,update,load,server}
    create              Create a new database
    update              Search NVD to associate stored CVEs with CWEs
    load                Load associate datasource to database
    server              Launch a sqlite_web gui

options:
  -h, --help            show this help message and exit
  -l <log level>, --log-level <log level>
                        Set log level (Default: INFO) (['INFO', 'DEBUG', 'ERROR'])
  -s, --silent          Run in silent mode
```

### Load

> Load data from data sources into database

```
usage: threat_actor_db <database file> load [-h] [-u] <path>

Load associate datasource to database

positional arguments:
  <path>        Root directory of the csvs to load

options:
  -h, --help    show this help message and exit
  -u, --update  Search NVD to associate stored CVEs with CWE
```

```bash
docker run --rm -v <path/to/db_root>:/data threat_db <path/to/db_root/db_file> <options> load <assiciation type> <path/to/db_root/ds_file>
```

- `<path/to/db_root>`: Path to mounted directory with SQLite database and datasource
- `<.../db_file>`: Path to SQLite database (will create new db if no file)
- `<assiciation type>`: Type of associate relationship to add
- `<.../ds_file>`: Path to data source csv

```bash
python3 threat_actor_db <path/to/db_file> <options> load <assiciation type> <path/to/ds_file>
```

- `<path/to/db_file>`: Path to SQLite database (will create new db if no file)
- `<assiciation type>`: Type of associate relationship to add
- `<path/to/ds_file>`: Path to data source csv

!THE FILE NAMES ARE IMPORTANT! They MUST correspond to the name of the association table

### Create

> Create a new empty database

```
usage: threat_actor_db <database file> create [-h] [-f]

Create a new database

options:
  -h, --help   show this help message and exit
  -f, --force  Overwrite existing database if exists.
```

```bash
docker run --rm -v <path/to/db_root>:/data threat_db <path/to/db_root/db_file> <options> create
```

```bash
python3 threat_actor_db <path/to/db_file> <options> create
```

## Update

> Query NVD to associate CVEs with CWEs

```
usage: threat_actor_db <database file> update [-h]

Search NVD to associate stored CVEs with CWEs

options:
  -h, --help  show this help message and exit
```

```bash
docker run --rm -v <path/to/db_root>:/data threat_db <path/to/db_root/db_file> <options> update
```

```bash
python3 threat_actor_db <path/to/db_file> <options> update
```

### Server

> Launch a [sqlite_web](https://github.com/coleifer/sqlite-web) server to view database in the browser. This is a
> lightweight alternative to using the KasmVNC

```
usage: threat_actor_db <database file> server [-h] '<arg>' ['<arg>' ...]

Launch a sqlite_web gui. For server args, run '... server '-h''

positional arguments:
  '<arg>'     Arguments for sqlite_web server inside SINGLE quotes. ex: ... server '-H' '0.0.0.0'

options:
  -h, --help  show this help message and exit

```

```bash
docker run --rm -it -p 8080:8080 -v <path/to/db_root>:/data threat_db <path/to/db_root/db_file> <options> server '-H' '0.0.0.0' <add. args>
```

If you change the port, make sure the docker port changes as well

```bash
python3 threat_actor_db <path/to/db_file> <options> server <add. args>
```