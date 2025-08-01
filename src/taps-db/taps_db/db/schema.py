"""
File: schema.py
Description: Loads the database schema from YAML for use in other db modules.
@author: Ibrahim Matar
"""
import os
import yaml

# Load the schema on module import
with open(f"{os.path.dirname(__file__)}/ddl/schema.yaml", "r", encoding="utf-8") as f:
    _SCHEMA = yaml.safe_load(f)
    NODE_SCHEMA = _SCHEMA.get('nodes', {})
    RELATIONSHIP_SCHEMA = _SCHEMA.get('relationships', {})
    # add all inverses
    for rel, props in RELATIONSHIP_SCHEMA.items():

        if props and 'inverse' in props:
            RELATIONSHIP_SCHEMA[props['inverse']]['inverse'] = rel
