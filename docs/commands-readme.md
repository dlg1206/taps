# Threat Database Commands

> [!WARNING]  
> Docker is still experimental and may not be functioning

## Quickstart Guide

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
usage: threat_actor_db [-h] [-l <log level>] [-s]
                       {update,load,load-csaf,load-advisory,load-attack} ...

Neo4j Threat Actor Database

positional arguments:
  {update,load,load-csaf,load-advisory,load-attack}
    update              Search NVD to update CVEs with data
    load                Load CSV data to database
    load-csaf           Load the CISA CSAF database into the db
    load-advisory       Load the CISA advisory database into the db
    load-attack         Load the MITRE ATT&CK threat actors and tools into the
                        db

options:
  -h, --help            show this help message and exit
  -l <log level>, --log-level <log level>
                        Set log level (Default: INFO) (['INFO', 'DEBUG',
                        'ERROR'])
  -s, --silent          Run in silent mode
```

### load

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
  -i, --init    First time init of database - Load constraints into database
                before data
  -u, --update  Search NVD to update CVEs with data and add CWE data
```

### load-attack

```
usage: threat_actor_db load-attack [-h] [-t {actor,tool}]

Load the MITRE ATT&CK threat actors and tools into the db

options:
  -h, --help            show this help message and exit
  -t {actor,tool}, --threat-type {actor,tool}
                        Determine which threat type to save
```

### load-csaf

```
usage: threat_actor_db load-csaf [-h] [-u] [--update-repo] [-f] <path>

Load the CISA CSAF database into the db

positional arguments:
  <path>         Root directory of local clone of the CISA CSAF repo

options:
  -h, --help     show this help message and exit
  -u, --update   Update CSAFs in the database even if they match the CSAF repo
                 commit
  --update-repo  Update CISA CSAF repo if out of date
  -f, --force    Overwrite existing data
```

### load-csaf

```
usage: threat_actor_db load-csaf [-h] [-u] [--update-repo] [-f] <path>

Load the CISA CSAF database into the db

positional arguments:
  <path>         Root directory of local clone of the CISA CSAF repo

options:
  -h, --help     show this help message and exit
  -u, --update   Update CSAFs in the database even if they match the CSAF repo
                 commit
  --update-repo  Update CISA CSAF repo if out of date
  -f, --force    Overwrite existing data
```

### update

```
usage: threat_actor_db update [-h] [--of-interest] [-f]

Search NVD to update CVEs with data and add CWE data

options:
  -h, --help     show this help message and exit
  --of-interest  Only query for CVEs that have direct connection to a tool or
                 threat actor
  -f, --force    Overwrite existing data from NVD if it exists
```

## Getting Started

To rebuild all the data locally, the following is a simple one-liner to add all the data:

```bash
python3 src/threat_actor_db load data/sources --init \
&& python3 src/threat_actor_db load-attack -t tool \
&& python3 src/threat_actor_db load-attack -t actor \
&& python3 src/threat_actor_db load-csaf data/cisa_csaf \
&& python3 src/threat_actor_db load-advisory -r advisory \
&& python3 src/threat_actor_db load-advisory -r analysis \
&& python3 src/threat_actor_db update -c data/cwec_v4.17.xml --of-interest
```