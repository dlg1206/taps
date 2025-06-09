# Database DDL

> Rough DDL structure of the Neo4j Threat Actor Database. The YAML representation of each Entity can be found
> in [`schema.yaml`](../src/threat_actor_db/db/ddl/schema.yaml)

## Table of Contents

- [Actor](#actor)
- [Campaign](#campaign)
- [Country](#country)
- [CVE](#cve)
- [CWE](#cwe)
- [Tool](#tool)
- [Consequence](#consequence)
- [CISA CSAF](#cisa-csaf)
- [CISA Advisory](#cisa-advisory)
- [CISA Analysis](#cisa-analysis)

# Nodes

## Actor

> A threat actor or group (ie. Volt Typhoon, Velvet Ant, Lazarus Group, etc)

### Properties

|        **Name**        | **Type** |            **Description**            |
|:----------------------:|:--------:|:-------------------------------------:|
|          `id`          |   str    |           Name of the actor           |
|     `description`      |   str    |       Description of the actor        |
|      `attack_id`       |   str    |            MITRE ATT&CK ID            |
|  `attack_description`  |   str    | MITRE ATT&CK description of the actor |
|    `attack_source`     |   str    |       MITRE ATT&CK url of data        |
| ` attack_last_queried` | datetime |  Last time queried MITRE ATT&CK url   |
|       `sources`        | Set[str] | Collection of sources for adding data |

### Relationships

- **End Node:** [`Actor`](#actor)
    - `ALSO_KNOWN_AS`
    - `REFERENCES`
- **End Node:** [`Campaign`](#campaign)
    - `PART_OF`
- **End Node:** [`Country`](#country)
    - `ASSOCIATED_WITH`
    - `REFERENCES`
- **End Node:** [`CVE`](#CVE)
    - `EXPLOITED`
    - `REFERENCES`
- **End Node:** [`Tool`](#tool)
    - `USED`
    - `REFERENCES`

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

|    **Name**    | **Type** |                            **Description**                            |
|:--------------:|:--------:|:---------------------------------------------------------------------:|
|      `id`      |   str    |                                CVE ID                                 |
|     `cvss`     |  float   | Common Vulnerability Scoring System (CVSS) score of the vulnerability |
| `publish_date` | datetime |                         Date published in NVD                         |
| `description`  |   str    |                       CVE description from NVD                        |
| `last_queried` | datetime |              Timestamp when description was last updated              |
|    `source`    |   str    |                   NVD API endpoint used to get data                   |

### Relationships

- **End Node:** [`Actor`](#actor)
    - `REFERENCES`
- **End Node:** [`Campaign`](#campaign)
    - `ASSOCIATED_WITH`
- **End Node:** [`Country`](#country)
    - `REFERENCES`
- **End Node:** [`CWE`](#CWE)
    - `HAS_WEAKNESS`
- **End Node:** [`Tool`](#tool)
    - `REFERENCES`

## CWE

> A Common Weakness Enumeration (CWE) associated with an attack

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

|        **Name**        | **Type** |                    **Description**                    |
|:----------------------:|:--------:|:-----------------------------------------------------:|
|          `id`          |   str    |                   Name of the tool                    |
|        `class`         |   str    | Class of tooling (ie. util, malware, ransomware, etc) |
|      `attack_id`       |   str    |                    MITRE ATT&CK ID                    |
|  `attack_description`  |   str    |         MITRE ATT&CK description of the tool          |
|    `attack_source`     |   str    |               MITRE ATT&CK url of data                |
| ` attack_last_queried` | datetime |          Last time queried MITRE ATT&CK url           |
|       `sources`        | Set[str] |         Collection of sources for adding data         |

### Relationships

- **End Node:** [`Actor`](#actor)
    - `USED_BY`
    - `REFERENCES`
- **End Node:** [`Campaign`](#campaign)
    - `ASSOCIATED_WITH`
- **End Node:** [`Country`](#country)
    - `ASSOCIATED_WITH`
    - `REFERENCES`
- **End Node:** [`CVE`](#CVE)
    - `EXPLOITED`
    - `REFERENCES`
- **End Node:** [`Tool`](#tool)
    - `ALSO_KNOWN_AS`
    - `REFERENCES`

## Consequence

> A consequence of a CWE

### Properties

| **Name**  | **Type**  |      **Description**      |
|:---------:|:---------:|:-------------------------:|
|   `id`    |    str    |     Hash of contents      |
| `scopes`  | List[str] |  Scopes of consequences   |
| `impacts` | List[str] | Result of the consequence |

## CISA CSAF

> A Common Security Advisory Framework (CSAF) alert issued by CISA in their [CSAF repo](https://github.com/cisagov/CSAF)

### Properties

|        **Name**        |       **Type**       |                            **Description**                             |
|:----------------------:|:--------------------:|:----------------------------------------------------------------------:|
|          `id`          |         str          |                               ID of CSAF                               |
|      `git_commit`      |         str          | Short SHA Hash of the the commit of the repo the data was sourced from |
|        `title`         |         str          |                          Title of the report                           |
|         `type`         | 'vex', 'icsa' icsma' |                  Type of report this CSAF represents                   |
| `initial_release_date` |       datetime       |               Timestamp when the CSAF was first released               |
| `current_release_date` |       datetime       |               Timestamp when the CSAF was last released                |
|       `summary`        |         str          |                     Short summary of the advisory                      |
|     `last_queried`     |       datetime       |              Timestamp when description was last updated               |
|        `source`        |         str          |                   URL of raw GitHub JSON of the CSAF                   |
|       `article`        |         str          |           URL to the related CISA article about the advisory           |

### Relationships

- **End Node:** [`Actor`](#actor)
    - `REFERENCES`
- **End Node:** [`Country`](#country)
    - `REFERENCES`
- **End Node:** [`CVE`](#CVE)
    - `REFERENCES`
- **End Node:** [`Tool`](#tool)
    - `REFERENCES`

## CISA Advisory

> A general security advisory released by CISA

### Properties

|    **Name**     | **Type** |                          **Description**                          |
|:---------------:|:--------:|:-----------------------------------------------------------------:|
|      `id`       |   str    |                          ID of Advisory                           |
| `last_updated`  | datetime |              Timestamp when report was last updated               |
| `stix_json_url` |   str    | URL to the Structured Threat Information eXpression (STIX) report |
|    `content`    |   str    |               Webscrapped content from the article                |
| `last_queried`  | datetime |            Timestamp when description was last updated            |
|    `source`     |   str    |                  URL to the related CISA article                  |

### Relationships

- **End Node:** [`Actor`](#actor)
    - `REFERENCES`
- **End Node:** [`Country`](#country)
    - `REFERENCES`
- **End Node:** [`CVE`](#CVE)
    - `REFERENCES`
- **End Node:** [`Tool`](#tool)
    - `REFERENCES`

## CISA Analysis

> Analysis and retrospective report of cyber incidents released by CISA

### Properties

|    **Name**     | **Type** |                          **Description**                          |
|:---------------:|:--------:|:-----------------------------------------------------------------:|
|      `id`       |   str    |                          ID of Analysis                           |
| `last_updated`  | datetime |              Timestamp when report was last updated               |
| `stix_json_url` |   str    | URL to the Structured Threat Information eXpression (STIX) report |
|    `content`    |   str    |               Webscrapped content from the article                |
| `last_queried`  | datetime |            Timestamp when description was last updated            |
|    `source`     |   str    |                  URL to the related CISA article                  |

### Relationships

- **End Node:** [`Actor`](#actor)
    - `REFERENCES`
- **End Node:** [`Country`](#country)
    - `REFERENCES`
- **End Node:** [`CVE`](#CVE)
    - `REFERENCES`
- **End Node:** [`Tool`](#tool)
    - `REFERENCES`