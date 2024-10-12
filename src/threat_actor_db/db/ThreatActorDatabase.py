"""
File: ThreatActorDatabase.py
Description: Sqlite database interface for handling threat actor data

@author Derek Garcia
"""
import os
from contextlib import contextmanager
from sqlite3 import Connection, Cursor, connect, IntegrityError, OperationalError
from typing import List, Set

DDL_PATH = f"{os.path.dirname(__file__)}/ddl"   # path to ddb to make db


class ThreatActorDatabase:
    """
    Database for threat actor details
    """

    def __init__(self, db_location: str, ddl_location: str = DDL_PATH, force_rebuild: bool = False):
        """
        Open interface to SQL db. If it doesn't exist, create new database

        :param db_location: Location of the sqlite database
        :param force_rebuild: Force rebuild the DB
        """
        self._db_location = db_location

        # If db exists, don't rebuild
        if os.path.exists(self._db_location) and not force_rebuild:
            return
        # delete old iff exists
        if os.path.exists(self._db_location):
            os.remove(self._db_location)
        # build db
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                # recursive parse ddl directory
                for root, dirs, files in os.walk(ddl_location):
                    for file in files:
                        # skip any non sql files
                        if not (file.endswith(".sql")):
                            continue
                        # Execute sql file
                        with open(os.path.join(root, file), 'r') as sql_file:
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
        except OperationalError as oe:
            # todo handle can't connect
            raise oe
        finally:
            if conn:
                conn.rollback()  # clear any uncommitted transactions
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
        except OperationalError as oe:
            # todo handle can't connect
            raise oe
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
                except IntegrityError as ie:
                    print(ie)  # todo handle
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
                except IntegrityError as ie:
                    print(ie)  # todo handle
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
                except IntegrityError as ie:
                    print(ie)  # todo handle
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
        self._attribute_cve_to_threat_actor(actor_id, cve_id, source)

    def add_cwe(self, cve_id: str, cwe_id: str) -> None:
        """
        Attribute CWE to a CVE. Will add the CVE and CWE to database if it doesn't exist

        :param cve_id: CVE to attribute to the cwe to
        :param cwe_id: CWE to add
        """
        self._insert_cve(cve_id)
        self._insert_cwe(cwe_id)
        self._attribute_cwe_to_cve(cwe_id, cve_id)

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

    def get_all_unprocessed_cves(self) -> List[str]:
        """
        Get all CVEs in the database
        """
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    cur.execute("SELECT cve_id FROM cve WHERE searched_nvd = 0;")
                    return [entry[0] for entry in cur.fetchall()]  # flatten list of tuples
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

    def get_associated_cwes(self, threat_actor: str) -> List[str]:
        """
        Get all the associated CWEs associated with a threat actor

        :param threat_actor: Name of threat actor
        :return: list of CWEs associated to the threat actor
        """
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    cve_ids = self.get_associated_cves(threat_actor)
                    cwe_ids: Set[str] = set()
                    for cve_id in cve_ids:
                        # Join cve and cwe table via join table
                        cur.execute("SELECT cw.cwe_id FROM cwe cw "
                                    "JOIN cve_cwe cc ON cw.cwe_id = cc.cwe_id "
                                    "JOIN cve cv ON cv.cve_id = cc.cve_id "
                                    "WHERE cv.cve_id = (?);", (cve_id,))
                        cwe_ids.update({entry[0] for entry in cur.fetchall()})  # flatten list of tuples
                    return list(cwe_ids)
                finally:
                    conn.commit()

    # UPDATE

    def _attribute_cve_to_threat_actor(self, actor_id: int, cve_id: str, source: str) -> None:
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
                except IntegrityError as ie:
                    print(ie)  # todo handle
                finally:
                    conn.commit()

    def _attribute_cwe_to_cve(self, cwe_id: str, cve_id: str):
        """
        Add a CWE to a CVE

        :param cwe_id: CWE to add
        :param cve_id: CVE to attribute to the CWE to
        """
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    cur.execute("INSERT INTO cve_cwe VALUES (?, ?);", (cve_id.upper(), cwe_id.upper()))
                    conn.commit()
                    # todo - don't assume update from nvd
                    cur.execute("UPDATE cve SET searched_nvd = 1 WHERE cve_id = (?);", (cve_id.upper(),))
                    conn.commit()
                except IntegrityError as ie:
                    print(ie)  # todo handle
                finally:
                    conn.commit()

    def attribute_technical_impact_to_cwe(self, cwe_id: str, impact_id: int) -> None:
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
                except IntegrityError as ie:
                    print(ie)  # todo handle
                finally:
                    conn.commit()
