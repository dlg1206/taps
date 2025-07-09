# Developer's README

> [!NOTE]  
> This project has changed _DRASTICALLY_ since the last release. If you are interested in the SQLite implementation
> and / or Grounded Theory support, see [v1 release](https://github.com/dlg1206/taps/tree/1.0.0).


If you're the poor soul tasked with reusing this or moderating this for another project - I apologize in advance.
I've done my best to keep up with comments and documentation, but I get this can get very confusing. Consider
this your "guide" to this mess. If it's too much, feel free to reach out :)

As previously mentioned, a LOT has changed since v1 (rewrote 80% at least), but if this is the only version you've seen
lucky you!
However, if you have, the rough layout and structure ~~is~~ was still the same.

# Project layout

There are 3 main modules:

- [api](../src/taps-api): Flask API server for interacting with Ollama models and Neo4j Database
- [db](../src/taps-db/taps_db)
  This ~~is~~ was the true monster. I've gutted nearly all of it, replacing a million join tables with a graph database,
  which makes things MUCH easier - hindsight is 20/20 _sigh_

This is the main part of the code:

- [\_\_main\_\_.py](../src/taps-db/taps_db/__main__.py): CLI entrance
- [cisa](../src/taps-db/taps_db/cisa): module for collection CISA vuln data
- [recon](../src/taps-db/taps_db/recon): module for web scrapping for threat details
- [util](../src/taps-db/taps_db/util): module with misc. util scripts
- [vuln](../src/taps-db/taps_db/vuln): module with scripts to scrape for CVE and CWE data

See the next [section](#working-with-neo4j-schema) for details on how to work with the custom schema

- [shared](../src/taps-shared/taps_shared): Collection of util scripts shared between the api and db modules

When developing the modules, I highly recommend creating separate virtual environments within the `taps-*` directory
and installing only the dependencies for the given module.

# Working with Neo4j Schema

If you're looking to expand on this dataset, this is the section to focus on. Since graph databases are unstructured, I
wrote a framework to ensure some consistency.
For the full schema details, see the [schema doc](db-schema-readme.md). This section is focused on explaining how to
expand on the schema.

#### The Schema

I've created a "[schema.yaml](../src/taps-db/taps_db/db/ddl/schema.yaml)" file that is the main framework. The main
entity structure is like so:

```yaml
Entity_Name:
  properties:
    - "prop_1"
    ...
    - "prop_n"
```

- `Entity_Name` (REQUIRED): Unique name of the Node or Relationship in the database
- `properties` (optional): List of additional properties for this entity

There are two types of entities: **Nodes** (objects) and **Relationships** (pointers between objects).
Nodes have a few additional fields:

```yaml
...
required_properties:
  - "prop_1"
  ...
  - "prop_n"
relationships:
  Relationship_Name:
    - "Node_Name_1"
    ...
    - "Node_Name_n"
```

- `required_properties` (REQUIRED): List of required properties for this node. Each must be unique to that node, ie uid.
  This is used for matching later. As of now best practice is just to use 1 key
- `relationships` (optional): List of relationships that this node has with other nodes.
- `Relationship_Name`: Name of the relationship this Node has. Name MUST be defined as a key in the
  overall `relationships` object.
    - The list of nodes are the ending node of this relationship. Name MUST be defined as a key in the overall `nodes`
      object.

> [!WARNING]  
> The following is still supported, but discouraged to prevent redundant relationships

Relationships can have one additional optional keyword: `inverse`

```yaml
inverse: "Relationship_Name"
```

- `inverses` (optional): The inverse relationship to this one. The inverse relationship MUST have been defined.

Finally, the list of Nodes and Relationships are recorded under their respective keys words:

```yaml
nodes:
  ...
relationships:
  ...
```

#### Updating the Schema Workflow

1. Update the "ddl" - make the desired changes to the [schema.yaml](../src/taps-db/taps_db/db/ddl/schema.yaml)
2. If adding any new Nodes or relationships (as opposed to additional properties), update the respective enum
   in [entity.py](../src/taps-db/taps_db/db/entity.py) with the value matching the keyword name in the yaml file

And that's it!

If you do modify or make changes, be kind to future devs and update the docs :)