# Threat Actor Database

> Database threat actors associated CVEs and other details
> 
> [Commands README](docs/commands-readme.md) for usage of CLI tool
> 
> [Database Schema](docs/db-schema-readme.md) for description of database
> 
> [Developer's README](docs/developer-readme.md)

> [!NOTE]  
> This project has changed _DRASTICALLY_ since the last release. If you are interested in the SQLite implementation and / or Grounded Theory support, see [v1 release](https://github.com/dlg1206/threat-actor-database/tree/1.0.0).

## Quickstart

1. Clone repo
```bash
git clone git@github.com:dlg1206/threat-actor-database.git
```

If you want to load CISA CSAFs, update clone the submodules as well:
```bash
cd threat-actor-database && git submodule update --init --recursive
```

2. Create an `.env` file

Create an `.env` file in this directory and copy the values below. Set any `<...-here>` with your credentials. The Optional can be changed if desired, otherwise can be safely excluded

```
# Requried
NEO4J_AUTH=<user-pw-here>
# Optional
NEO4J_USER=
BOLT_URI=
BOLT_PORT=
NVD_API_KEY=
```

1. Launch Neo4j Database

```bash
docker compose up -d
```

This will launch a Neo4j Database that can be accessed at http://localhost:7474/ by default, using the credentials set in the `.env` file

For populating with data, see the [Getting Started](docs/commands-readme.md#getting-started) section in the [commands readme](docs/commands-readme.md).

