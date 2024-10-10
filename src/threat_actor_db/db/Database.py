"""
File: Database.py
Description: Sqlite database interface for handling threat actor data

@author Derek Garcia
"""
import os
from contextlib import contextmanager
from sqlite3 import Connection, Cursor, OperationalError, connect, IntegrityError

DEFAULT_DB_PATH = "data/db/threat_actor.db"
DEFAULT_DDL_PATH = "data/ddl"


class Database:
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
    def _insert_threat_actor(self, name: str) -> int:
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    cur.execute("INSERT INTO threat_actor (name) VALUES (?);", (name.lower(),))
                    conn.commit()
                finally:
                    conn.commit()
                    return self.get_threat_actor_id(name)

    def _insert_cve(self, cve_id: str) -> str:
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    cur.execute("INSERT INTO cve (cve_id) VALUES (?);", (cve_id.upper(),))
                    conn.commit()
                finally:
                    conn.commit()
                    return cve_id.upper()

    def _insert_cwe(self, cwe_id: str) -> str:
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    cur.execute("INSERT INTO cwe (cwe_id) VALUES (?);", (cwe_id.upper(),))
                    conn.commit()
                finally:
                    conn.commit()
                    return cwe_id.upper()

    def add_threat_actor(self, name:str, cve_id: str, source: str):
        actor_id = self._insert_threat_actor(name)
        self._insert_cve(cve_id)
        self._attach_threat_actor_cve(actor_id, cve_id, source)

    # READ
    def get_threat_actor_id(self, name: str) -> int:
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    actor_id = cur.execute("SELECT actor_id FROM threat_actor WHERE name == (?);", (name.lower(),))
                    return actor_id.fetchall()[0][0]
                finally:
                    conn.commit()

    # UPDATE
    def _attach_technical_impact(self, cwe_id: str, impact_id: int) -> None:
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    cur.execute("INSERT INTO cwe__technical_impact VALUES (?, ?);", (cwe_id.upper(), impact_id))
                    conn.commit()
                finally:
                    conn.commit()

    def _attach_threat_actor_cve(self, actor_id: int, cve_id: str, source: str) -> None:
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    cur.execute("INSERT INTO threat_actor__cve VALUES (?, ?, ?);", (actor_id, cve_id.upper(), source))
                    conn.commit()
                finally:
                    conn.commit()