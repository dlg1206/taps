"""
File: ThreatActorDatabase.py
Description: Sqlite database interface for handling threat actor data

@author Derek Garcia
"""
import os
from contextlib import contextmanager
from sqlite3 import Connection, Cursor, connect, IntegrityError, OperationalError
from typing import List, Set, Tuple

from enum import Enum

DDL_PATH = f"{os.path.dirname(__file__)}/ddl"  # path to ddb to make db


class Table(Enum):
    CAMPAIGN = "campaign"
    COUNTRY = "country"
    THREAT_GROUP = "threat_group"
    THREAT_ACTOR = "threat_actor"
    CVE = "cve"
    CWE = "cwe"


class JoinTable(Enum):
    CWE__TECHNICAL_IMPACT = "cwe__technical_impact"
    CAMPAIGN__COUNTRY = "campaign__country"
    CAMPAIGN__THREAT_ACTOR = "campaign__threat_actor"
    CAMPAIGN__THREAT_GROUP = "campaign__threat_group"
    COUNTRY__THREAT_ACTOR = "country__threat_actor"
    COUNTRY__THREAT_GROUP = "country__threat_group"
    THREAT_ACTOR__CVE = "threat_actor__cve"
    THREAT_GROUP__CVE = "threat_group__cve"
    CVE__CWE = "cve__cwe"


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

    def _insert(self, table: Table | JoinTable, values: List[str], columns: List[str] = None) -> None:
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                # build SQL
                columns_names = f"({', '.join(columns)})" if columns else ""  # ( c1, ..., cN )
                params = f"({', '.join('?' for _ in values)})"  # ( ?, ..., N )
                sql = f"INSERT INTO {table.value} {columns_names} VALUES {params};"

                # execute
                try:
                    cur.execute(sql, values)
                    conn.commit()
                except OperationalError as oe:
                    # failed to insert
                    print(oe) # todo -handle

    def _select(self, table: Table | JoinTable, columns: List[str] = None, where_equals: (str, str) = None) -> List[Tuple[str]]:
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                # build SQL
                columns_names = f"({', '.join(columns)})" if columns else "*"  # ( c1, ..., cN )
                sql = f"SELECT {columns_names} FROM {table.value}"
                # add where clause if given
                if where_equals:
                    sql = f"{sql} WHERE {where_equals[0]} = (?)"

                # execute
                cur.execute(f"{sql};", (where_equals[1],) or [])
                return cur.fetchall()

    #
    # PRIVATE CREATE
    #

    # campaign
    # coutnry
    # cve
    # cwe
    def insert_campaign(self, name: str) -> int:
        # insert if dne
        try:
            self._insert(Table.CAMPAIGN, [name], columns=['name'])
        except IntegrityError as ie:
            print(ie)  # todo handle
        return int(self._select(Table.CAMPAIGN, where_equals=('name', name))[0][0])

    def _insert_threat_actor(self, threat_actor: str, type: str) -> int:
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
                    return self._get_threat_actor_id(threat_actor)
                except IntegrityError as ie:
                    print(ie)  # todo handle

    def _insert_threat_group(self, threat_group: str) -> int:
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    cur.execute("INSERT INTO threat_actor (name) VALUES (?);", (threat_group.lower(),))
                    conn.commit()
                    return self._get_threat_actor_id(threat_group)
                except IntegrityError as ie:
                    print(ie)  # todo handle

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
                    return cve_id.upper()
                except IntegrityError as ie:
                    print(ie)  # todo handle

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
                    return cwe_id.upper()
                except IntegrityError as ie:
                    print(ie)  # todo handle

    #
    # PRIVATE READ
    #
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
                    return actor_id.fetchall()[0][0]  # unpack resulting tuple, todo - handle dne
                finally:
                    conn.commit()

    #
    # PRIVATE UPDATE
    #

    def _add_association(self, join_table: JoinTable, left: str, right: str, source: str) -> None:
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                try:
                    sql = f"INSERT INTO {join_table.value} VALUES (?, ?, ?);"
                    cur.execute(sql, (left, right, source))
                    conn.commit()
                except IntegrityError as ie:
                    print(ie)  # todo handle

    #
    # PUBLIC READ
    #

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
                    cwe_ids = {}
                    for cve_id in cve_ids:
                        # Join cve and cwe table via join table
                        cur.execute("SELECT cw.cwe_id FROM cwe cw "
                                    "JOIN cve__cwe cc ON cw.cwe_id = cc.cwe_id "
                                    "JOIN cve cv ON cv.cve_id = cc.cve_id "
                                    "WHERE cv.cve_id = (?);", (cve_id,))
                        cwe_ids.update({entry[0] for entry in cur.fetchall()})  # flatten list of tuples
                    return list(cwe_ids)
                finally:
                    conn.commit()

    #
    # PUBLIC UPDATE
    #
