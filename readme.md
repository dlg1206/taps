# Threat Actor Database

> Database threat actors associated CVEs
> [Commands README](docs/commands-readme.md) for development of dataset
> [Developer's README](docs/developer-readme.md)

## Quickstart

1. Launch GUI

```bash
docker compose up -d
```

This will launch a [sqlitebrowser](https://docs.linuxserver.io/images/docker-sqlitebrowser/) from
a [KasmVNC](https://github.com/linuxserver/docker-baseimage-kasmvnc) base image. By default, the databases
at [data/db](data/db) will be made available inside the container. To change sqlitebrowser or KasmVNC configs,
see [Container Configuration](#Container-Configuration).

2. Access the KasmVNC

- HTTP: http://localhost:3000
- HTTPS: https://localhost:3001

3. Open the database file
    1. In the top left, open the database tab <img src="docs/assets/step_1.png">
    2. Select `computer` and open the `/` directory <img src="docs/assets/step_2.png">
    3. Open the `/_database` folder and open the `.db` file <img src="docs/assets/step_3.png">
    4. The SQLite database will open and ready for viewing or editing <img src="docs/assets/final.png">

## Container Configuration

The full list of available environment variables
are [here](https://docs.linuxserver.io/images/docker-sqlitebrowser/#options-in-all-kasmvnc-based-gui-containers) but the
following can be copy-pasted into a `.env` file and updated as needed:

```
# Optional username / password
CUSTOM_USER=
PASSWORD=
# User and Group IDs
PUID=
PGID=
# Timezone
TZ=
# For external ports, internal can be set with CUSTOM_PORT and CUSTOM_HTTPS_PORT respctively
HTTP_PORT=
HTTPS_PORT=
# Path to mount directory with .db files
ROOT_DB_DIR=
```

## Workflow
1. Create [Datasources](data/sources)
Special csv files that are loaded into the database and build associations between data points
2. Launch th GUI for coding
Use to GUI to add descriptions and code data
