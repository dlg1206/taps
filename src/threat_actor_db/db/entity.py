import uuid
from abc import ABC
from enum import Enum
from typing import List, Set, Dict, Any, Tuple, Optional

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
    CONSEQUENCE = "Consequence"

    def get_relation_to(self, other_node_type: "NodeType") -> Optional["RelationshipType"]:
        """
        Get the relation to another node
        # todo - assumes only one type of relation to other node

        :param other_node_type: Other node to get the relation to
        :return: RelationType or None if none exists
        """
        node_schema = _NODE_SCHEMA.get(self.value)
        relationships = node_schema.get('relationships')
        # no relationships
        if not relationships:
            return None
        # check each relationship to see if one exists to the given node
        return next((RelationshipType(k) for k, v in relationships.items() if other_node_type.value in v), None)


class RelationshipType(Enum):
    ALSO_KNOWN_AS = "ALSO_KNOWN_AS"
    PART_OF = "PART_OF"
    ASSOCIATED_WITH = "ASSOCIATED_WITH"
    EXPLOITED = "EXPLOITED"
    EXPLOITED_BY = "EXPLOITED_BY"
    USED = "USED"
    USED_BY = "USED_BY"
    RELATED_TO = "RELATED_TO"
    HAS_CONSEQUENCE = "HAS_CONSEQUENCE"
    HAS_WEAKNESS = "HAS_WEAKNESS"
    WEAKNESS_OF = "WEAKNESS_OF"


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
    def __init__(self, entity_type: NodeType | RelationshipType, properties: Dict[str, Any]):
        if isinstance(entity_type, NodeType):
            entity_schema = _NODE_SCHEMA.get(entity_type.value)
        else:
            entity_schema = _RELATIONSHIP_SCHEMA.get(entity_type.value)
        # entity has no properties - common with relationships
        if not entity_schema:
            entity_schema = {}
        # params are valid
        self._id = uuid.uuid4()
        self._type: NodeType | RelationshipType = entity_type
        # split between required and properties
        required_property_keys = set(entity_schema.get('required_properties', []))
        self._required_properties: Dict[str, str | int] = {k: properties.get(k) for k in required_property_keys}
        self._properties: Dict[str, Any] = {k: v for k, v in properties.items() if k not in required_property_keys}

    @classmethod
    def _create(cls, entity_type: NodeType | RelationshipType, properties: Dict[str, Any]) -> "Entity":
        """
        Create new instance of an entity with properties

        :param entity_type: Entity that this object is an instance of
        :param properties: Properties of the node
        """
        _validate_entity(entity_type, set(properties.keys()))
        return cls(entity_type, properties)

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
    def __init__(self, relationship_type: RelationshipType, properties: Dict[str, Any]):
        super().__init__(relationship_type, properties)

    @classmethod
    def create(cls, start_node_type: NodeType, rel_type: RelationshipType, end_node_type: NodeType,
               properties: Dict[str, Any] = None) -> "Relationship":
        """
        Create new instance of a relationship with properties

        :param start_node_type: Starting Node type
        :param rel_type: Relationship type
        :param end_node_type: Ending Node type
        :param properties: Properties of the relationship
        """
        _validate_relationship(start_node_type, rel_type, end_node_type)
        return cls._create(rel_type, properties or {})


class Node(Entity):
    def __init__(self, node_type: NodeType, properties: Dict[str, Any]):
        """
        Create new instance of a node with properties

        :param node_type: Node that this object is an instance of
        :param properties: Properties of the node
        """
        super().__init__(node_type, properties)

    @classmethod
    def create(cls, node_type: NodeType, properties: Dict[str, Any]) -> "Node":
        """
        Factory method to create a node using the shared _create method from Entity.

        :param node_type: Node that this object is an instance of
        :param properties: Properties of the node
        :return: A new Node instance
        """
        return cls._create(node_type, properties)


class RelationshipFactory:

    def __init__(self, start_node_label: str, end_node_label: str):
        """
        Factory to create verified instances between nodes and their relationship

        :param start_node_label: Start Node Label
        :param end_node_label: End Node Label
        :raises InvalidRelationshipError: If relationship between the nodes does not exist
        """
        s, e = NodeType(start_node_label), NodeType(end_node_label)
        r = s.get_relation_to(e)
        # assert relationship exists
        if not r:
            raise InvalidRelationshipError(s, r, e)
        _validate_relationship(s, r, e)
        self._start_node_type = s
        self._rel_type = r
        self._end_node_type = e

    @property
    def rel_type(self):
        return self._rel_type

    def create_entities(self, start_node_properties: Dict[str, Any],
                        rel_properties: Dict[str, Any],
                        end_node_properties: Dict[str, Any], reverse: bool = False) -> Tuple[Node, Relationship, Node]:
        """
        Create instances of all entities in this relationship

        :param start_node_properties: Start node properties
        :param rel_properties: Relationship Properties
        :param end_node_properties: End node properties
        :param reverse: Return the inverse relationship (Default: False)
        :return: Start Node, Relationship, End Node
        """
        # Create instances
        start_node = Node.create(self._start_node_type, start_node_properties)
        end_node = Node.create(self._end_node_type, end_node_properties)
        # return reversed results
        if reverse:
            # validate the inverse
            relationship = Relationship.create(end_node.type, end_node.type.get_relation_to(start_node.type),
                                               start_node.type, rel_properties)
            return end_node, relationship, start_node
        # return normal results
        relationship = Relationship(self._rel_type, rel_properties)  # use stored results since already validated
        return start_node, relationship, end_node


def _validate_entity(entity_type: NodeType | RelationshipType, property_keys: Set[str]) -> None:
    """
    Validate the entry has data matching the schema

    :param entity_type: Type of entity to attempt to construct
    :param property_keys: set of keys being used
    :raises InvalidEntityError: If the given entity doesn't have a defined schema
    :raises MissingRequiredPropertyKeyError: If one or more required keys are missing
    :raises InvalidPropertyKeyError: If one or more property keys are not found in the schema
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
        # remove accepted and required
        unknown_keys = list(property_keys - set(properties) - set(entity_schema.get('required_properties', {})))
        if unknown_keys:
            raise InvalidPropertyKeyError(entity_type, unknown_keys)
    # entity is valid


def _validate_relationship(start_node_type: NodeType, relationship_type: RelationshipType,
                           end_node_type: NodeType) -> None:
    """
    Validate the relationship between two node types

    :param start_node_type: Starting Node type
    :param relationship_type: Relationship type
    :param end_node_type: Ending Node type
    :raises NoRelationshipsError: If the starting node doesn't have any relationships
    :raises MissingRelationshipError: If the starting node doesn't have the requested relationship
    :raises InvalidRelationshipError: If the requested relationship doesn't exist between the start and end node
    """
    # verify the staring node schema exists
    node_start_schema = _NODE_SCHEMA.get(start_node_type.value)
    if not node_start_schema:
        raise MissingEntityError(start_node_type)

    # verify the end schema exists
    if not _NODE_SCHEMA.get(end_node_type.value):
        raise MissingEntityError(end_node_type)

    # verify starting node has relationships
    relationships = node_start_schema.get('relationships')
    if not relationships:
        raise NoRelationshipsError(start_node_type)

    # verify this node has the provided relationship type
    if relationship_type.value not in relationships:
        raise MissingRelationshipError(start_node_type, relationship_type)

    # verify this node has the provided relationship type with the end node
    if end_node_type.value not in relationships.get(relationship_type.value):
        raise InvalidRelationshipError(start_node_type, relationship_type, end_node_type)
    # relationship exists
