"""
File: ThreatActorDatabase.py
Description: Sqlite database interface for handling threat actor data

@author Derek Garcia
"""
import os
from contextlib import contextmanager
from sqlite3 import Connection, Cursor, connect
from typing import List

DEFAULT_DB_PATH = "data/db/threat_actor.db"
DEFAULT_DDL_PATH = "data/ddl"


class ThreatActorDatabase:
    """
    Database for threat actor details
    """

    def __init__(self, db_location: str = DEFAULT_DB_PATH):
        """
        Create new SQLite instance if it does not exist

        :param db_location: Location of the sqlite database
        """
        # use defaults if empty or none
        self._db_location = DEFAULT_DB_PATH if db_location is None or not db_location else db_location
        self._ddl_location = DEFAULT_DDL_PATH

        # build db
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                # Enable foreign key constraints
                cur.execute("PRAGMA foreign_keys = ON;")

                for file in os.scandir(self._ddl_location):
                    # skip any non sql files
                    if not (file.is_file() and file.name.endswith(".sql")):
                        continue
                    # Execute sql file
                    with open(file, 'r') as sql_file:
                        cur.executescript(sql_file.read())

    @contextmanager
    def _open_connection(self) -> Connection:
        """
        Open a connection that can be closed on exit

        :return: Database connection
        """
        conn = None
        try:
            conn = connect(self._db_location)
            yield conn
        finally:
            if conn:
                conn.commit()
                conn.close()

    @contextmanager
    def _get_cursor(self, connection: Connection) -> Cursor:
        """
        Open a cursor that can be closed on exit

        :param connection: Database connection to get the cursor for
        :return: cursor
        """
        cur = None
        try:
            cur = connection.cursor()
            cur.execute("PRAGMA foreign_keys = ON;")  # enforce foreign keys
            yield cur
        finally:
            if cur:
                cur.close()

    # CREATE
    def _insert_threat_actor(self, threat_actor: str) -> int:
        """
        Insert a new threat actor.

        :param threat_actor: Name of thread actor
        :return: ID of threat actor
        """
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    cur.execute("INSERT INTO threat_actor (name) VALUES (?);", (threat_actor.lower(),))
                    conn.commit()
                finally:
                    conn.commit()
                    return self._get_threat_actor_id(threat_actor)

    def _insert_cve(self, cve_id: str) -> str:
        """
        Insert new CVE

        :param cve_id: CVE to add
        :return: CVE id
        """
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    cur.execute("INSERT INTO cve (cve_id) VALUES (?);", (cve_id.upper(),))
                    conn.commit()
                finally:
                    conn.commit()
                    return cve_id.upper()

    def _insert_cwe(self, cwe_id: str) -> str:
        """
        Insert new CWE

        :param cwe_id: CWE to add
        :return: CWE id
        """
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    cur.execute("INSERT INTO cwe (cwe_id) VALUES (?);", (cwe_id.upper(),))
                    conn.commit()
                finally:
                    conn.commit()
                    return cwe_id.upper()

    def add_threat_actor(self, threat_actor: str, cve_id: str, source: str) -> None:
        """
        Add a new threat actor to the database. If the actor already exists, update it with the CVE and source info

        :param threat_actor: Name of threat actor
        :param cve_id: CVE to attribute to the threat actor
        :param source: URL or source that attributes the CVE to the threat actor
        """
        actor_id = self._insert_threat_actor(threat_actor)
        self._insert_cve(cve_id)
        self._attach_threat_actor_cve(actor_id, cve_id, source)

    # READ
    def _get_threat_actor_id(self, threat_actor: str) -> int:
        """
        Get the id of a threat actor

        :param threat_actor: Name of threat actor
        :return: ID of the threat actor
        """
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    actor_id = cur.execute("SELECT actor_id FROM threat_actor WHERE name == (?);",
                                           (threat_actor.lower(),))
                    return actor_id.fetchall()[0][0]  # unpack resulting tuple
                finally:
                    conn.commit()

    def get_associated_cves(self, threat_actor: str) -> List[str]:
        """
        Get all the associated CVEs associated with a threat actor

        :param threat_actor: Name of threat actor
        :return: list of CVEs associated to the threat actor
        """
        actor_id = self._get_threat_actor_id(threat_actor)
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    # Join threat actor and cve table via join table
                    cur.execute("SELECT c.cve_id FROM cve c "
                                "JOIN threat_actor__cve tc ON c.cve_id = tc.cve_id "
                                "JOIN threat_actor t ON tc.actor_id = t.actor_id "
                                "WHERE t.actor_id = (?);", (actor_id,))
                    return [entry[0] for entry in cur.fetchall()]  # flatten list of tuples
                finally:
                    conn.commit()

    # UPDATE
    def _attach_technical_impact(self, cwe_id: str, impact_id: int) -> None:
        """
        Add technical impact associated with the cwe

        :param cwe_id: CWE ID
        :param impact_id: ID of the technical impact
        """
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    cur.execute("INSERT INTO cwe__technical_impact VALUES (?, ?);", (cwe_id.upper(), impact_id))
                    conn.commit()
                finally:
                    conn.commit()

    def _attach_threat_actor_cve(self, actor_id: int, cve_id: str, source: str) -> None:
        """
        Add a CVE associated with a threat actor

        :param actor_id: Threat actor ID
        :param cve_id: CVE to attribute to the threat actor
        :param source: URL or source that attributes the CVE to the threat actor
        """
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    cur.execute("INSERT INTO threat_actor__cve VALUES (?, ?, ?);", (actor_id, cve_id.upper(), source))
                    conn.commit()
                finally:
                    conn.commit()
