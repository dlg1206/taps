import os
from contextlib import contextmanager
from enum import Enum
from typing import Any, Dict

from dotenv import load_dotenv
from neo4j import GraphDatabase, Session

from logger import logger

"""
File: database.py
Description: neo4j database interface for handling threat actor data

@author Derek Garcia
"""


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
