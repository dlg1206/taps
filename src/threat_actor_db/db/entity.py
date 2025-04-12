import uuid
from abc import ABC
from enum import Enum
from typing import List, Union, Set, Dict, Tuple, Any

from db import _NODE_SCHEMA, _RELATIONSHIP_SCHEMA

"""
File: entity.py
Description: Node construction and generation from yaml schema

@author Derek Garcia
"""


class NodeType(Enum):
    ACTOR = "Actor"
    CAMPAIGN = "Campaign"
    COUNTRY = "Country"
    CVE = "CVE"
    CWE = "CWE"
    TOOL = "Tool"


class RelationshipType(Enum):
    ALSO_KNOWN_AS = "ALSO_KNOWN_AS"
    PART_OF = "PART_OF"
    ASSOCIATED_WITH = "ASSOCIATED_WITH"
    EXPLOITED = "EXPLOITED"
    USED = "USED"


class MissingEntityError(ValueError):
    """
    Entity is not found in schema
    """

    def __init__(self, entity: NodeType | RelationshipType):
        """
        Entity is not found in schema

        :param entity: Entity attempted to create
        """
        super().__init__(f"'{entity.value}' is an unsupported entity")


class InvalidPropertyKeyError(KeyError):
    """
    One or more keys are not found in the schema
    """

    def __init__(self, entity: NodeType | RelationshipType, unknown_keys: List[str]):
        """
        One or more keys are not found in the schema

        :param entity: Entity accessed
        :param unknown_keys: List of unknown keys
        """
        # Construct the error message
        if len(unknown_keys) == 1:
            message = f"'{unknown_keys[0]}' is an unsupported key for entity '{entity.value}'"
        else:
            message = f"{', '.join(f"'{k}'" for k in unknown_keys)} are unsupported keys for entity '{entity.value}'"

        super().__init__(message)


class MissingRequiredPropertyKeyError(KeyError):
    """
    One or more required keys are missing
    """

    def __init__(self, entity: NodeType | RelationshipType, missing_keys: List[str]):
        """
        One or more required keys are missing

        :param entity: Entity accessed
        :param missing_keys: List of missing keys
        """
        # Construct the error message
        if len(missing_keys) == 1:
            message = f"'{missing_keys[0]}' required key is missing for entity '{entity.value}'"
        else:
            message = f"{', '.join(f"'{k}'" for k in missing_keys)} are required keys are missing for entity '{entity.value}'"

        super().__init__(message)


class NoRelationshipsError(ValueError):
    """
    Attempt to access a relationship of node with no relationships
    """

    def __init__(self, node: NodeType):
        """
        Attempt to access a relationship of node with no relationships

        :param node: Attempted node
        """
        super().__init__(f"'{node.value}' does not have relationships")


class MissingRelationshipError(KeyError):
    """
    Attempt to access a relationship of node that does not exist
    """

    def __init__(self, node: NodeType, relationship: RelationshipType):
        """
        Attempt to access a relationship of node that does not exist

        :param node: Attempted node
        :param relationship: Attempted relationship
        """
        super().__init__(f"'{node.value}' does not have relationship type of type '{relationship.value}'")


class InvalidRelationshipError(ValueError):
    """
    Attempt to create relationship to node that does not exist
    """

    def __init__(self, start_node: NodeType, relationship: RelationshipType, end_node: NodeType):
        """
        Attempt to create relationship to node that does not exist

        :param start_node: Attempted start node
        :param relationship: Attempted relationship
        :param end_node: Attempted end node
        """
        super().__init__(
            f"'{start_node.value}' does not have relationship type of type '{relationship.value}' to node '{end_node.value}'")


class Entity(ABC):
    def __init__(self, entity_type: NodeType | RelationshipType, properties: Dict[str, str | int]):
        """
        Create new instance of an entity with properties

        :param entity_type: Entity that this object is an instance of
        :param properties: Properties of the node
        """
        entity_schema = _validate_entity(entity_type, set(properties.keys()))
        # params are valid
        self._id = uuid.uuid4()
        self._type: NodeType | RelationshipType = entity_type
        # split between required and properties
        required_property_keys = set(entity_schema.get('required_properties', []))
        self._required_properties: Dict[str, str | int] = {k: properties.get(k) for k in required_property_keys}
        self._properties: Dict[str, str | int] = {k: v for k, v in properties.items() if k not in required_property_keys}

    @property
    def id(self):
        return self._id

    @property
    def type(self):
        return self._type

    @property
    def required_properties(self):
        return self._required_properties

    @property
    def properties(self):
        return self._properties


class Relationship(Entity):
    def __init__(self, relationship_type: RelationshipType, properties: Dict[str, str | int]):
        """
        Create new instance of a relationship with properties

        :param relationship_type: Relationship that this object is an instance of
        :param properties: Properties of the node
        """
        super().__init__(relationship_type, properties)


class Node(Entity):
    def __init__(self, node_type: NodeType, properties: Dict[str, str | int]):
        """
        Create new instance of a node with properties

        :param node_type: Node that this object is an instance of
        :param properties: Properties of the node
        """

        super().__init__(node_type, properties)
        self._relationships: Dict[uuid, Tuple[Node, Relationship]] = dict()

    def _validate_relationship(self, relationship_type: RelationshipType, end_node_type: NodeType) -> None:
        """
        Validate the relationship exists

        :param end_node_type: Ending Node type
        :raises InvalidEntityError: If the given nodes doesn't have a defined schema
        """
        # verify this node has relationships
        node_start_schema = _NODE_SCHEMA.get(self.type.value)
        relationships = node_start_schema.get('relationships')
        if not relationships:
            raise NoRelationshipsError(self.type)

        # verify this node has the provided relationship type
        if relationship_type.value not in relationships:
            raise MissingRelationshipError(self.type, relationship_type)

        # verify the end schema exists
        if not _NODE_SCHEMA.get(end_node_type.value):
            raise MissingEntityError(end_node_type)

        # verify this node has the provided relationship type with the end node
        if end_node_type.value not in relationships.get(relationship_type.value):
            raise InvalidRelationshipError(self.type, relationship_type, end_node_type)
        # relationship exists

    def add_relationship(self, relationship: Relationship, end_node: "Node", is_directional: bool = False) -> None:
        """
        Add a relationship to another node

        :param relationship: Relationship to add
        :param end_node: Ending node to add the relationship to
        :param is_directional: Add the same relationship in reverse (Default: False)
        """
        self._validate_relationship(relationship.type, end_node.type)
        self._relationships[end_node.id] = (end_node, relationship)
        # todo - add bidirectional


def _validate_entity(entity_type: NodeType | RelationshipType, property_keys: Set[str]) -> Dict[str, Any]:
    """
    Validate the entry has data matching the schema

    :param entity_type: Type of entity to attempt to construct
    :param property_keys: set of keys being used
    :raises InvalidEntityError: If the given entity doesn't have a defined schema
    :raises MissingRequiredPropertyKeyError: If one or more required keys are missing
    :raises InvalidPropertyKeyError: If one or more property keys are not found in the schema
    :return: Verified entity schema
    """
    # verify the schema exists
    entity_schema = _NODE_SCHEMA.get(entity_type.value) \
        if isinstance(entity_type, NodeType) else _RELATIONSHIP_SCHEMA.get(entity_type.value)

    if not entity_schema:
        raise MissingEntityError(entity_type)

    # verify all required keys are present
    required_properties = entity_schema.get('required_properties')
    if required_properties:
        missing_keys = list(set(required_properties) - property_keys)
        if missing_keys:
            raise MissingRequiredPropertyKeyError(entity_type, missing_keys)

    # verify provided keys have no unknown keys
    properties = entity_schema.get('properties')
    if properties:
        unknown_keys = list(property_keys - set(properties) - set(required_properties))  # remove accepted and required
        if unknown_keys:
            raise InvalidPropertyKeyError(entity_type, unknown_keys)
    # node is valid
    return entity_schema
