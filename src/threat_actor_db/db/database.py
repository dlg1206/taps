import os
from contextlib import contextmanager
from enum import Enum

from dotenv import load_dotenv
from neo4j import GraphDatabase, Session

from logger import logger

DDL_PATH = f"{os.path.dirname(__file__)}/ddl"  # path to ddl to make db

"""
File: database.py
Description: neo4j database interface for handling threat actor data

@author Derek Garcia
"""


class Node(Enum):
    """
    Generic node to be expanded on by implementations
    """


class Relationship(Enum):
    """
    Generic relationship to be expanded on by implementations
    """


class Neo4jDatabase:
    """
    Generic interface for accessing a SQLite Database
    """

    def __init__(self, ddl_location: str = DDL_PATH):
        """
        Open interface to neo4j db. If it doesn't exist, create new database

        :param ddl_location: Location of the ddl
        """
        # todo - best way to handle this?
        load_dotenv()
        self._uri = os.getenv("BOLT_URI")
        self._driver = GraphDatabase.driver(
            self._uri,
            auth=(os.getenv("NEO4J_USER", 'neo4j'), os.getenv("NEO4J_AUTH")))

        # todo - delete iff exits

        # build db
        cypher_files = []
        # recursive parse ddl directory
        for root, dirs, files in os.walk(ddl_location):
            for file in files:
                # skip any non sql files
                if not (file.endswith('.cypher')):
                    continue
                cypher_files.append(os.path.join(root, file))

        with self._driver.session() as session:
            for cypher_file in logger.get_data_queue(cypher_files, 'Creating Database', 'file'):
                # Execute sql file
                with open(cypher_file, 'r') as file:
                    logger.debug_msg(f"Loading {cypher_file}")
                    for line in file.readlines():
                        # todo - hotfix to ignore comments
                        if line.startswith('\n') or line.startswith("/"):
                            continue
                        session.run(line.strip())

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
