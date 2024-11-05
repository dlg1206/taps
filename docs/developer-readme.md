# Developer's README

If you're the poor soul tasked with reusing this or moderating this for another project - I apologize in advance.
I've done my best to keep up with comments, but this is still 200+ files and I've had to figure out code before, so
consider
this your "guide" to this mess. If it's too much, feel free to reach out :)

# [src/threat_actor_db](../src/threat_actor_db)

This is the main part of the code - simple stuff first:

- [\_\_main\_\_.py](../src/threat_actor_db/__main__.py): argparse cli entrance
- [log](../src/threat_actor_db/log): custom logging package
- [mitre](../src/threat_actor_db/mitre): interface to scrape mitre website for cwe data
- [nvd](../src/threat_actor_db/nvd): interface to scrape nvd website for cve data

## [db](../src/threat_actor_db/db)

This is the true monster. It's split between generic db logic and threat actor specifics

### Database Generic / Grounded Theory Tables

If you're looking to reuse this for another GT project, this is the section to focus on.

- [database](../src/threat_actor_db/db/database.py): The database generic for using SQLite
- [GT DDL](../src/threat_actor_db/db/ddl/code): DDL for GT coding

This logic has been explicitly kept separate for the _explicit_ purpose of being reused one day. 95% should just be
copy-paste with your logic ontop, small exception with the [coding tables](../src/threat_actor_db/db/ddl/code/tag),
that will need to be updated with your tables.

### Everything Else

If you're looking to expand on this, this is the section to focus on.

- [Threat DDL](../src/threat_actor_db/db/ddl/data): DDL for all the threat actor datapoints
- [ta tables](../src/threat_actor_db/db/threat_actor_tables.py): Util enums for ddl tables
- [ta db](../src/threat_actor_db/db/threat_actor_database.py): Implementation specific interface for ta data

## Adding Associations

The many-to-many relationships were alot, but I've done my best to streamline the process. It is still very tedious
though :(

1. Add the new `.sql` to the [ddl directory](../src/threat_actor_db/db/ddl)
2. Add the corresponding tables and associations to the [ta tables](../src/threat_actor_db/db/threat_actor_tables.py)
3. Add the new upload / associate methods to [ta db](../src/threat_actor_db/db/threat_actor_database.py)

All the code is _very_ similar, so it should be easy copy-paste