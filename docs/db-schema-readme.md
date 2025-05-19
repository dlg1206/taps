# Database DDL

> Rough DDL structure of the Neo4j Threat Actor Database. The YAML representation of each Entity can be found
> in [`schema.yaml`](../src/threat_actor_db/db/ddl/schema.yaml)

## Table of Contents

- [Actor](#actor)
    - [properties](#properties)
    - [relationships](#relationships)
- [Campaign](#campaign)
    - [properties](#properties-1)
    - [relationships](#relationships-1)
- [Country](#country)
    - [properties](#properties-2)
    - [relationships](#relationships-2)
- [CVE](#cve)
    - [properties](#properties-3)
    - [relationships](#relationships-3)
- [CWE](#cwe)
    - [properties](#properties-4)
    - [relationships](#relationships-4)
- [Tool](#tool)
    - [properties](#properties-5)
    - [relationships](#relationships-5)
- [Consequence](#consequence)
    - [properties](#properties-6)

# Nodes

## Actor

> A threat actor or group (ie. Volt Typhoon, Velvet Ant, Lazarus Group, etc)

### Properties

|   **Name**    | **Type** |            **Description**            |
|:-------------:|:--------:|:-------------------------------------:|
|     `id`      |   str    |           Name of the actor           |
| `description` |   str    |       Description of the actor        |
|   `sources`   | Set[str] | Collection of sources for adding data |

### Relationships

- **End Node:** [`Actor`](#actor)
    - `ALSO_KNOWN_AS`
- **End Node:** [`Campaign`](#campaign)
    - `PART_OF`
- **End Node:** [`Country`](#country)
    - `ASSOCIATED_WITH`
- **End Node:** [`CVE`](#CVE)
    - `EXPLOITED`
- **End Node:** [`Tool`](#tool)
    - `USED`

## Campaign

> A campaign of a series of associated attacks

### Properties

|   **Name**    | **Type** |            **Description**            |
|:-------------:|:--------:|:-------------------------------------:|
|     `id`      |   str    |         Name of the campaign          |
| `description` |   str    |      Description of the campaign      |
|   `sources`   | Set[str] | Collection of sources for adding data |

### Relationships

- **End Node:** [`Actor`](#actor)
    - `ASSOCIATED_WITH`
- **End Node:** [`Country`](#country)
    - `ASSOCIATED_WITH`
- **End Node:** [`CVE`](#CVE)
    - `ASSOCIATED_WITH`
- **End Node:** [`Tool`](#tool)
    - `ASSOCIATED_WITH`

## Country

> A county or nation state involved with threats

### Properties

| **Name** | **Type** |   **Description**   |
|:--------:|:--------:|:-------------------:|
|   `id`   |   str    | Name of the country |

### Relationships

- **End Node:** [`Actor`](#actor)
    - `ASSOCIATED_WITH`
- **End Node:** [`Country`](#country)
    - `ASSOCIATED_WITH`
- **End Node:** [`Tool`](#tool)
    - `ASSOCIATED_WITH`

## CVE

> A Common Vulnerabilities and Exposure (CVE) associated with an attack

### Properties

|    **Name**    | **Type**  |               **Description**               |
|:--------------:|:---------:|:-------------------------------------------:|
|      `id`      |    str    |                   CVE ID                    |
| `description`  |    str    |          CVE description from NVD           |
| `last_queried` | timestamp | Timestamp when description was last updated |
|    `source`    |    str    |      NVD API endpoint used to get data      |

### Relationships

- **End Node:** [`Actor`](#actor)
    - `EXPLOITED_BY`
- **End Node:** [`Campaign`](#campaign)
    - `ASSOCIATED_WITH`
- **End Node:** [`CWE`](#CWE)
    - `HAS_WEAKNESS`
- **End Node:** [`Tool`](#tool)
    - `EXPLOITED_BY`

## CWE

> A Common Weakness Enumneration (CWE) associated with an attack

### Properties

|        **Name**         | **Type**  |                **Description**                 |
|:-----------------------:|:---------:|:----------------------------------------------:|
|          `id`           |    str    |                     CWE ID                     |
|         `name`          |    str    |              Common name for CWE               |
|      `description`      |    str    |           CWE description from MITRE           |
|      `abstraction`      |    str    |            Abstraction level of CVE            |
|       `structure`       |    str    |                Structure of CWE                |
| `modes_of_introduction` | List[str] | When during the SDLC the CWE can be introduced |
| `likelihood_of_exploit` |    str    |             Likelihood of exploit              |
|     `last_queried`      |    str    |         MITRE CWE catalog was indexed          |

### Relationships

- **End Node:** [`CVE`](#CVE)
    - `WEAKNESS_OF`
- **End Node:** [`CWE`](#CWE)
    - `REQUIRES`
    - `CAN_ALSO_BE`
    - `STARTS_WITH`
    - `CAN_PRECEDE`
    - `CHILD_OF`
    - `PEER_OF`
- **End Node:** [`Consequence`](#Consequence)
    - `HAS_CONSEQUENCE`

## Tool

> A tool or malware used in an attack

### Properties

|   **Name**    | **Type** |                    **Description**                    |
|:-------------:|:--------:|:-----------------------------------------------------:|
|     `id`      |   str    |                   Name of the tool                    |
|    `class`    |   str    | Class of tooling (ie. util, malware, ransomware, etc) |
| `description` |   str    |                Description of the tool                |
|   `sources`   | Set[str] |         Collection of sources for adding data         |

### Relationships

- **End Node:** [`Actor`](#actor)
    - `USED_BY`
- **End Node:** [`Campaign`](#campaign)
    - `ASSOCIATED_WITH`
- **End Node:** [`Country`](#country)
    - `ASSOCIATED_WITH`
- **End Node:** [`CVE`](#CVE)
    - `EXPLOITED`

## Consequence

> A consequence of a CWE

### Properties

| **Name**  | **Type**  |      **Description**      |
|:---------:|:---------:|:-------------------------:|
|   `id`    |    str    |     Hash of contents      |
| `scopes`  | List[str] |  Scopes of consequences   |
| `impacts` | List[str] | Result of the consequence |


