"""
File: entity.py
Description: Node construction and generation from yaml schema

@author Derek Garcia
"""

from __future__ import annotations
import hashlib

from enum import Enum
from typing import List, Dict, Any

from taps_db.db.schema import NODE_SCHEMA, RELATIONSHIP_SCHEMA


class NodeType(Enum):
    """Enumeration of different node types in the database."""
    # CISA Advisories
    CISA_ADVISORY = "CISA_Advisory"
    CISA_ANALYSIS = "CISA_Analysis"
    CISA_CSAF = "CISA_CSAF"
    # CVE and CWE
    CVE = "CVE"
    CWE = "CWE"
    CONSEQUENCE = "Consequence"
    # Threat Actor
    ACTOR = "Actor"
    COUNTRY = "Country"
    TOOL = "Tool"
    def get_required_properties(self) -> List[str]:
        """Get list of required properties for this node type."""
        node_schema = NODE_SCHEMA.get(self.value)
        return node_schema.get('required_properties', [])

    def get_relations_to(self, end_node_type: 'NodeType') -> List['RelationshipType']:
        """
        Get all relationship types that connect this node type to the given end node type.
        
        :param end_node_type: The target node type
        :return: List of RelationshipType enums that connect to the end node type
        """
        node_schema = NODE_SCHEMA.get(self.value)
        relationships = node_schema.get('relationships', {})

        matching_relationships = []
        for rel_type_str, end_nodes in relationships.items():
            if end_node_type.value in end_nodes:
                # Convert string to RelationshipType enum
                for rel_type in RelationshipType:
                    if rel_type.value == rel_type_str:
                        matching_relationships.append(rel_type)
                        break

        return matching_relationships

    def get_relationship_to(self, rel_type: 'RelationshipType') -> 'NodeType' | None:
        """Get the target node type for a given relationship type."""
        node_schema = NODE_SCHEMA.get(self.value)
        relationships = node_schema.get('relationships')
        # no relationships
        if not relationships:
            return None
        # find relationship that matches
        for rel, end_nodes in relationships.items():
            if rel == rel_type.value:
                # get first for now
                # TODO: better handling of multiple end nodes
                return NodeType(end_nodes[0])
        # no relationship found
        return None


class RelationshipType(Enum):
    """Enumeration of different relationship types between nodes."""
    # generic
    REFERENCES = "REFERENCES"
    ALSO_KNOWN_AS = "ALSO_KNOWN_AS"
    # CVE
    HAS_WEAKNESS = "HAS_WEAKNESS"
    EXPLOITED = "EXPLOITED"
    # CWE
    HAS_CONSEQUENCE = "HAS_CONSEQUENCE"
    # CWE to CWE
    PEER_OF = "PEER_OF"
    PARENT_OF = "PARENT_OF"
    CHILD_OF = "CHILD_OF"
    # Threat Actor
    USED = "USED"


class InvalidPropertyKeyError(Exception):
    """Exception raised when an invalid property key is used for an entity."""
    def __init__(self, key: str, entity_type: 'NodeType' | 'RelationshipType'):
        super().__init__(f"'{key}' is an unsupported key for entity '{entity_type.value}'")
class MissingRequiredPropertiesError(Exception):
    """Exception raised when required properties are missing from an entity."""
    def __init__(self, key: str, entity_type: 'NodeType' | 'RelationshipType'):
        super().__init__(f"'{key}' is a required key for entity '{entity_type.value}'")
class MissingEntityError(Exception):
    """Exception raised when a required entity is missing from the schema."""
    def __init__(self, entity_type: 'NodeType'):
        super().__init__(f"'{entity_type.value}' is not a defined node in the schema")


class Entity:
    """Base class for database entities (nodes and relationships)."""
    def __init__(self, entity_type: NodeType | RelationshipType, properties: Dict[str, Any]):
        if isinstance(entity_type, NodeType):
            entity_schema = NODE_SCHEMA.get(entity_type.value)
        else:
            entity_schema = RELATIONSHIP_SCHEMA.get(entity_type.value)
        # entity has no properties - common with relationships
        if not entity_schema:
            entity_schema = {}
        # validate props
        allowed_keys = set(entity_schema.get('properties', []))
        required_keys = set(entity_schema.get('required_properties', []))
        allowed_keys.update(required_keys)
        # check for invalid props
        for key in properties.keys():
            if key not in allowed_keys:
                raise InvalidPropertyKeyError(key, entity_type)
        # check for missing required props
        for key in required_keys:
            if key not in properties:
                raise MissingRequiredPropertiesError(key, entity_type)
        self.type = entity_type
        # split props into req and optional
        self.required_properties = {k: v for k, v in properties.items() if k in required_keys}
        self.properties = {
            k: v for k, v in properties.items()
            if k in allowed_keys and k not in required_keys
        }
    @classmethod
    def create(
        cls,
        entity_type: 'NodeType' | 'RelationshipType',
        properties: Dict[str, Any]
    ) -> 'Entity':
        """Factory method to create an entity instance."""
        return cls(entity_type, properties)


class Node(Entity):
    """Represents a node in the database graph."""
    @classmethod
    def create(cls, entity_type: NodeType, properties: Dict[str, Any]) -> 'Node':
        """Create a new Node instance."""
        return cls(entity_type, properties)

    @property
    def match_id(self) -> str:
        """
        Generate a unique match_id for the node based on its required properties.
        For all node types, the 'id' field is the primary identifier.
        """
        # Use the 'id' field as the match_id since it's the primary identifier for all node types
        if 'id' in self.required_properties:
            return str(self.required_properties['id'])
        # Fallback: create a hash of all required properties
        props_str = "|".join([f"{k}={v}" for k, v in sorted(self.required_properties.items())])
        return hashlib.md5(props_str.encode()).hexdigest()

    def create_relationship_to(self,
                               end_node_type: NodeType,
                               relationship_type: RelationshipType,
                               properties: Dict[str, Any] = None) -> 'Relationship':
        """Create a relationship from this node to another node type."""
        return Relationship.create(self.type, relationship_type, end_node_type, properties)


class Relationship(Entity):
    """Represents a relationship between nodes in the database graph."""
    def __init__(self,
                 start_node_type: NodeType,
                 relationship_type: RelationshipType,
                 end_node_type: NodeType,
                 properties: Dict[str, Any]):
        super().__init__(relationship_type, properties)
        # save the inverse if one is defined
        entity_schema = RELATIONSHIP_SCHEMA.get(relationship_type.value, {})
        # get inverse if properties
        if entity_schema:
            inverse = entity_schema.get('inverse')
            self.inverse = RelationshipType(inverse) if inverse else None
        else:
            self.inverse = None
        # validate relationship can exist
        Relationship._validate(start_node_type, relationship_type, end_node_type)
    @staticmethod
    def _validate(start_node_type: NodeType,
                  relationship_type: RelationshipType,
                  end_node_type: NodeType) -> None:
        # verify the staring node schema exists
        node_start_schema = NODE_SCHEMA.get(start_node_type.value)
        if not node_start_schema:
            raise MissingEntityError(start_node_type)
        # verify the end schema exists
        if not NODE_SCHEMA.get(end_node_type.value):
            raise MissingEntityError(end_node_type)
        # check if relationship is defined for start node
        relationships = node_start_schema.get('relationships', {})
        if 'relationships' not in node_start_schema or relationship_type.value not in relationships:
            raise ValueError(
                f"Relationship '{relationship_type.value}' is not defined "
                f"for node type '{start_node_type.value}'"
            )
        # Check if the end node type is in the list of allowed end nodes for this relationship
        allowed_end_nodes = node_start_schema['relationships'][relationship_type.value]
        if end_node_type.value not in allowed_end_nodes:
            raise ValueError(
                f"Node type '{end_node_type.value}' is not an allowed end node "
                f"for relationship '{relationship_type.value}' on node '{start_node_type.value}'"
            )
    @classmethod
    def create(
        cls,
        start_node_type: NodeType,
        relationship_type: RelationshipType,
        end_node_type: NodeType,
        properties: Dict[str, Any] | None = None,
    ) -> 'Relationship':
        """Factory method to create a Relationship instance."""
        return cls(
            start_node_type,
            relationship_type,
            end_node_type,
            properties or {}
        )
