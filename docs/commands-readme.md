# Threat Database Commands

> Development commands for creating datasets

## Quickstart Guide

### Docker (Recommended)

1. Build Image

```bash
docker build -t threat_db:1.2.0 .
```

2. Run the container

```bash
docker run --rm -it threat_db:1.2.0  <commands>
```

### Locally

> This will install the python module locally

1. Change to [`src`](../src) directory

```bash
cd src
```

2. Create virtual python environment

```bash
python3 -m venv venv 
```

3. Activate virtual python environment

```bash
. venv/bin/activate
```

3. Install the required dependencies

```bash
pip install . 
```

4. Run module

```bash
python3 threat_actor_db <commands>
```

## Commands

```
usage: threat_actor_db [-h] [-l <log level>] [-s] {load} ...

Neo4j Threat Actor Database

positional arguments:
  {update,load}
    update              Search NVD to update CVEs with data
    load                Load CSV data to database

options:
  -h, --help            show this help message and exit
  -l <log level>, --log-level <log level>
                        Set log level (Default: INFO) (['INFO', 'DEBUG', 'ERROR'])
  -s, --silent          Run in silent mode
```

### Load

> Load data from data sources into database

```
usage: threat_actor_db load [-h] [-i] [-u] <path>

Load CSV data into the database based on configuration schema configuration.

This can be done automatically, but must follow a strict naming convention.
File names are case sensitive!
---
Node Data
- Filename: <node-label>.csv
- First row must indicate properties
    - node_prop_1, ..., node_prop_n
---
Relationship Data
- Filename: <node-label-a>__<node-label-b>.csv
    - append '__b' if relationships are bi-directional
- First row must indicate ids of nodes, then properties of relationship
    - id_a, id_b, rel_prop_1, ..., rel_prop_n


positional arguments:
  <path>        Root directory of the csvs to load

options:
  -h, --help    show this help message and exit
  -i, --init    First time init of database - Load constraints into database before data
  -u, --update  Search NVD to update CVEs with data
```

```bash
docker run --rm -it --env-file .env -v <path/to/db_root>:/data threat_db <options> load /data <options>
```

- ` --env-file .env`: Path to `.env` file used when creating the database
- `<path/to/db_root>`: Path to mounted directory with csvs to load

### Update

> Search NVD to update CVEs with data

```
usage: threat_actor_db update [-h] [-f]

Search NVD to update CVEs with data

options:
  -h, --help   show this help message and exit
  -f, --force  Overwrite existing data from NVD if it exists
```

```bash
docker run --rm -it --env-file .env threat_db <options> update <options>
```

- ` --env-file .env`: Path to `.env` file used when creating the database