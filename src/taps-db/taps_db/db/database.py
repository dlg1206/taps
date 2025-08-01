"""
File: database.py
Description: neo4j database interface for handling threat actor data

@author Derek Garcia
"""

import os
from typing import Self
import time

from neo4j import GraphDatabase
from neo4j.exceptions import TransientError, ConstraintError
from taps_shared.logger import logger

from taps_db.db.schema import NODE_SCHEMA
from taps_db.db.entity import Node, Relationship
DDL_PATH = f"{os.path.dirname(__file__)}/ddl/schema.yaml"
DEFAULT_USER = "neo4j"
DEFAULT_BOLT_URI = "bolt://localhost"
DEFAULT_BOLT_PORT = "7687"

MAX_ATTEMPTS = 3  # attempt to insert 3 times in case of deadlock


class Neo4jDatabase:
    """
    Generic interface for accessing a Neo4j Database
    """

    def __init__(self):
        """
        Create interface to neo4j db.

        'BOLT_URI' env variable is used (Default: bolt://localhost)
        'BOLT_PORT' env variable is used (Default: 7687)
        """
        bolt_uri = os.getenv('BOLT_URI', DEFAULT_BOLT_URI)
        bolt_port = os.getenv('BOLT_PORT', DEFAULT_BOLT_PORT)
        self._uri = f"{bolt_uri}:{bolt_port}"
        self._driver = None

    def _verify_connection(self) -> None:
        """
        Verify that a connection to the Neo4j database can be established.

        :raises RuntimeError: If connection was never established
        :raises ConnectionError: If failed to connect to the Neo4j database
        """
        logger.info("Attempting to access database")
        if not self._driver:
            raise RuntimeError("Database driver is not initialized")
        # attempt connection
        try:
            with self._driver.session() as session:
                session.run("RETURN 1")
        except Exception as e:
            raise ConnectionError(e) from e
        logger.info("Connected Successfully")

    def __enter__(self) -> Self:
        """
        Open database connection

        'NEO4J_USER' env variable provides username (default: neo4j).
        Preferred secret is 'NEO4J_PW' (password only).
        For backward-compatibility we also accept legacy 'NEO4J_AUTH' which may
        contain either just a password or the "user/password" form.
        The secret is read via os.getenv and used immediately to create the
        Neo4j driver; it is not stored on the class after that.

        :return: Neo4jDatabase with open connection
        """
        # Parse NEO4J_AUTH which can be in format "username/password" or just "password"
        # Prefer dedicated password var then fallback to legacy NEO4J_AUTH
        auth_env = os.getenv('NEO4J_PW') or os.getenv('NEO4J_AUTH')
        if not auth_env:
            raise ValueError("NEO4J_AUTH environment variable must be set")

        # Check if NEO4J_AUTH contains username/password format
        if '/' in auth_env:
            username, password = auth_env.split('/', 1)
        else:
            # Fall back to separate NEO4J_USER and NEO4J_AUTH (password only)
            username = os.getenv('NEO4J_USER', DEFAULT_USER)
            password = os.getenv('NEO4J_PW') or os.getenv('NEO4J_AUTH')

        self._driver = GraphDatabase.driver(
            self._uri,
            auth=(username, password))
        self._verify_connection()

        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        """
        Close database connection

        :param exc_type:
        :param exc_val:
        :param exc_tb:
        """
        if self._driver:
            self._driver.close()
            self._driver = None

    def load_constraints(self) -> None:
        """
        Load constraints from the schema yaml file
        """
        logger.info("Initializing database")
        with self._driver.session() as session:
            # enforce for unique keys
            for node_label in NODE_SCHEMA.keys():
                # Create the constraint query dynamically
                constraint_query = (
                    f"CREATE CONSTRAINT IF NOT EXISTS FOR (n:{node_label}) "
                    f"REQUIRE n.match_id IS UNIQUE;"
                )
                session.run(constraint_query)
        logger.info("Database initialized")

    def insert_node(self, node: Node, upsert: bool = False) -> bool:
        """
        Insert a node into the neo4j database

        :param node: Node to insert
        :param upsert: If True, will update node if it already exists. 
        If False, will create a new node
        :raises RuntimeError: If attempt to insert using a closed connection
        """
        # ensure open connection
        if not self._driver:
            raise RuntimeError("Database driver is not initialized")

        # Use parameterized query for match_id to handle special characters
        query = f"{'MERGE' if upsert else 'CREATE'} (n:{node.type.value} {{match_id: $match_id}})"

        # set all properties
        if node.required_properties or node.properties:
            query += " SET "
            set_clauses = []
            for key in node.required_properties:
                set_clauses.append(f"n.{key} = ${key}")
            for key in node.properties:
                set_clauses.append(f"n.{key} = ${key}")
            query += ", ".join(set_clauses)

        # Prepare parameters - include match_id
        parameters = {'match_id': node.match_id}
        parameters.update(node.required_properties)
        parameters.update(node.properties)

        # execute query
        with self._driver.session() as session:
            for attempt in range(MAX_ATTEMPTS):
                try:
                    result = session.run(query, parameters=parameters)
                    created = result.consume().counters.nodes_created > 0
                    return created
                except ConstraintError:
                    # Node already exists when using CREATE; return False
                    return False
                except TransientError as e:
                    if "DeadlockDetected" in str(e):
                        # Exponential back-off and retry
                        time.sleep(0.1 * (attempt + 1))
                        continue
                    raise
            # If we exhausted all attempts without success
            raise RuntimeError("Failed to insert node after retries")

    def insert_relationship(
        self,
        start_node: Node,
        relationship: Relationship,
        end_node: Node
    ) -> None:
        """
        Insert a relationship into the neo4j database. Will insert nodes to ensure they exist

        :param start_node: Start node
        :param relationship: Relationship between nodes
        :param end_node: End node
        :raises RuntimeError: If attempt to insert using a closed connection
        """
        # ensure open connection
        if not self._driver:
            raise RuntimeError("Database driver is not initialized")

        # ensure nodes exist
        self.insert_node(start_node)
        self.insert_node(end_node)

        # match by uids
        start_props = [f"{k}: $start_{k}" for k in start_node.required_properties]
        start_match = "{" + ", ".join(start_props) + "}"
        end_match = "{" + ", ".join([f"{k}: $end_{k}" for k in end_node.required_properties]) + "}"

        # add relationship properties
        rel_set_clause = ""
        if relationship.properties:
            rel_props = [f"r.`{k}` = $rel_{k}" for k in relationship.properties]
            rel_set_clause = "SET " + ", ".join(rel_props)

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
