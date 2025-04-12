import os
from contextlib import contextmanager

from dotenv import load_dotenv
from neo4j import GraphDatabase, Session

from db import _NODE_SCHEMA
from db.entity import Node, NodeType, Relationship, RelationshipType

"""
File: database.py
Description: neo4j database interface for handling threat actor data

@author Derek Garcia
"""
DDL_PATH = f"{os.path.dirname(__file__)}/ddl/schema.yaml"


class Neo4jDatabase:
    """
    Generic interface for accessing a SQLite Database
    """

    def __init__(self):
        """
        Open interface to neo4j db.
        """
        # todo - best way to handle this?
        load_dotenv()
        self._uri = os.getenv("BOLT_URI")
        self._driver = GraphDatabase.driver(
            self._uri,
            auth=(os.getenv("NEO4J_USER", 'neo4j'), os.getenv("NEO4J_AUTH")))

        # todo args to create or force create db from cypher or yaml
        with self._driver.session() as session:
            # enforce for unique keys
            for node_label, details in _NODE_SCHEMA.items():
                # todo - for now all required properties must be unique
                for unique_key in details.get('required_properties', []):
                    # Create the constraint query dynamically
                    session.run(
                        f"CREATE CONSTRAINT IF NOT EXISTS FOR (n:{node_label}) REQUIRE n.{unique_key} IS UNIQUE;")

    def close(self) -> None:
        """
        Close driver when finished
        # todo - find automagic way to do this
        """
        self._driver.close()

    @contextmanager
    def session(self) -> Session:
        """
        Open a session that will be closed on exit

        :return: session
        """
        session = None
        try:
            session = self._driver.session()
            yield session
        finally:
            if session:
                session.close()

    def insert_node(self, node: Node) -> None:
        """
        Insert a node into the neo4j database

        :param node: Node to insert into the database
        """

        query = f"MERGE (n:{node.type.value}"
        # add constraints
        if node.required_properties:
            # append keys
            composite_key = "{" + ", ".join([f"{k}: ${k}" for k in node.required_properties]) + "}"
            query += f" {composite_key})"
        else:
            query += ")"

        # add properties
        if node.properties:
            set_clause = ", ".join([f"n.{k} = ${k}" for k in node.properties])
            query = f" {query} ON CREATE SET {set_clause}"

        # execute query
        with self._driver.session() as session:
            session.run(query, parameters={**node.required_properties, **node.properties})

    def insert_relationship(self, start_node: Node, relationship: Relationship, end_node: Node,
                            is_bidirectional: bool = False) -> None:
        """
        Insert a relationship into the neo4j database.

        :param start_node: Start node
        :param relationship: Relationship between nodes
        :param end_node: End node
        :param is_bidirectional: Add a bidirectional relationship (Default: False)
        """

        # match by uids
        start_match = "{" + ", ".join([f"{k}: $start_{k}" for k in start_node.required_properties]) + "}"
        end_match = "{" + ", ".join([f"{k}: $end_{k}" for k in end_node.required_properties]) + "}"

        # add relationship properties
        rel_set_clause = ""
        if relationship.properties:
            rel_set_clause = "SET " + ", ".join([f"r.{k} = $rel_{k}" for k in relationship.properties])

        # generate query
        query = f"""
        MATCH (a:{start_node.type.value} {start_match})
        MATCH (b:{end_node.type.value} {end_match})
        MERGE (a)-[r:{relationship.type.value}]->(b)
        {rel_set_clause}
        """

        # generate params
        parameters = {
            **{f"start_{k}": v for k, v in start_node.required_properties.items()},
            **{f"end_{k}": v for k, v in end_node.required_properties.items()},
            **{f"rel_{k}": v for k, v in relationship.properties.items()},
        }

        # execute query
        with self._driver.session() as session:
            session.run(query, parameters)

        # if bidirectional, repeat in opposite direction
        if is_bidirectional:
            self.insert_relationship(end_node, relationship, start_node)
