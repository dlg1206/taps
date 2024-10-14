# Threat Actor Database CLI
> Database threat actors associated CVEs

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
usage: threat_actor_db [-h] [-l <log level>] [-s]
                       <database file> {cli,create,update,load} ...

Database threat actors associated CVEs

positional arguments:
  <database file>       Path to database file to create or use
  {cli,create,update,load}
    cli                 Launch CLI to interact with the database
    create              Create a new database
    update              Search NVD to associate stored CVEs with CWEs
    load                Load associate datasource to database

options:
  -h, --help            show this help message and exit
  -l, --log-level <log level>
                        Set log level (['INFO', 'DEBUG', 'ERROR'])
  -s, --silent          Run in silent mode
```

### Load
> Load data from data sources into database
```
usage: threat_actor_db <database file> load [-h] [-u] <association> <path>

positional arguments:
  <association>  Type of association to load (['cwe__technical_impact',
                 'campaign__country', 'campaign__threat_actor',
                 'campaign__threat_group', 'country__threat_actor',
                 'country__threat_group', 'threat_group__cve',
                 'threat_group__threat_actor', 'threat_actor__cve',
                 'cve__cwe'])
  <path>         CSV datasource to load

options:
  -h, --help     show this help message and exit
  -u, --update   Search NVD to associate stored CVEs with CWEs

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

### Create
> Create a new empty database
```
usage: threat_actor_db <database file> create [-h] [-f]

options:
  -h, --help   show this help message and exit
  -f, --force  Overwrite existing database if exists
```
```bash
docker run --rm -v <path/to/db_root>:/data threat_db <path/to/db_root/db_file> <options> create
```
```bash
python3 threat_actor_db <path/to/db_file> <options> create
```

## Update
> Query NVD to associate CVEs with CWEs
```bash
docker run --rm -v <path/to/db_root>:/data threat_db <path/to/db_root/db_file> <options> update
```
```bash
python3 threat_actor_db <path/to/db_file> <options> update
```

### CLI
> Open a CLI to interact with the database. CLI is still fairly buggy with limit usages
```bash
docker run --rm -it -v <path/to/db_root>:/data threat_db <path/to/db_root/db_file> <options> cli
```
```bash
python3 threat_actor_db <path/to/db_file> <options> cli
```



