"""
File: threat_actor_database.py
Description: Sqlite database interface for handling threat actor data

@author Derek Garcia
"""
import os
from contextlib import contextmanager
from enum import Enum
from sqlite3 import Connection, Cursor, connect, IntegrityError, OperationalError
from typing import List, Tuple, Callable

DDL_PATH = f"{os.path.dirname(__file__)}/ddl"  # path to ddb to make db


class Table(Enum):
    """
    Util enum that maps to SQLite tables
    """
    CAMPAIGN = "campaign"
    COUNTRY = "country"
    THREAT_GROUP = "threat_group"
    THREAT_ACTOR = "threat_actor"
    CVE = "cve"
    CWE = "cwe"


class Association(Enum):
    """
    Util enum that maps to SQLite join tables
    """
    CWE__TECHNICAL_IMPACT = "cwe__technical_impact"
    CAMPAIGN__COUNTRY = "campaign__country"
    CAMPAIGN__THREAT_ACTOR = "campaign__threat_actor"
    CAMPAIGN__THREAT_GROUP = "campaign__threat_group"
    COUNTRY__THREAT_ACTOR = "country__threat_actor"
    COUNTRY__THREAT_GROUP = "country__threat_group"
    THREAT_GROUP__CVE = "threat_group__cve"
    THREAT_GROUP__THREAT_ACTOR = "threat_group__threat_actor"
    THREAT_ACTOR__CVE = "threat_actor__cve"
    CVE__CWE = "cve__cwe"


class SearchResult:
    def __init__(self):
        self._campaigns: List[str] = []
        self._countries: List[str] = []
        self._threat_groups: List[str] = []
        self._threat_actors: List[str] = []
        self._cves: List[str] = []
        self._cwes: List[str] = []

    def __str__(self) -> str:
        return "todo"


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
        self._db_location = db_location if db_location.endswith('.db') else f"{db_location}.db"  # ensure '.db' file ext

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

    def _insert(self, table: Table | Association, values: List[str], columns: List[str] = None) -> None:
        """
        Generic insert into the database

        :param table: Table to insert into
        :param values: Values to insert
        :param columns: Optional column names to insert into (default: all)
        """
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
                    print(oe)  # todo -handle

    def _select(self, table: Table | Association, columns: List[str] = None, where_equals: Tuple[str, str] = None) \
            -> List[Tuple[str]]:
        """
        Generic select from the database

        :param table: Table to select from
        :param columns: optional column names to insert into (default: *)
        :param where_equals: optional where equals clause (column, value)
        """
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                # build SQL
                columns_names = f"({', '.join(columns)})" if columns else "*"  # ( c1, ..., cN )
                sql = f"SELECT {columns_names} FROM {table.value}"
                # add where clause if given
                if where_equals:
                    cur.execute(f"{sql} WHERE {where_equals[0]} = (?);", (where_equals[1],))
                else:
                    cur.execute(f"{sql};")
                return cur.fetchall()

    def _update(self, table: Table, updates: List[Tuple[str, str]], where_equals: Tuple[str, str] = None) -> None:
        """
        Generic update from the database

        :param table: Table to select from
        :param updates: list of upates to the table (column, value)
        :param where_equals: optional where equals clause (column, value)
        """
        with self._open_connection() as conn:
            with self._get_cursor(conn) as cur:
                # build SQL
                set_clause = ', '.join(f"{u[0]} = (?)" for u in updates)
                values = [u[1] for u in updates]
                sql = f"UPDATE {table.value} SET {set_clause}"

                # add where clause if given
                if where_equals:
                    sql = f"{sql} WHERE {where_equals[0]} = (?)"
                    values.append(where_equals[1])

                # execute
                try:
                    cur.execute(sql, values)
                    conn.commit()
                except OperationalError as oe:
                    # failed to insert
                    print(oe)  # todo -handle

    #
    # PRIVATE CREATE
    #

    def _insert_campaign(self, name: str) -> int:
        """
        Insert campaign
        
        :param name: Name of campaign
        :return: ID of campaign
        """
        # insert if dne
        try:
            self._insert(Table.CAMPAIGN, [name.lower()], columns=['name'])
        except IntegrityError as ie:
            print(ie)  # todo handle
        return int(self._select(Table.CAMPAIGN, where_equals=('name', name.lower()))[0][0])

    def _insert_country(self, name: str) -> int:
        """
        Insert country

        :param name: Name of country
        :return: ID of country
        """
        # insert if dne
        try:
            self._insert(Table.COUNTRY, [name.lower()], columns=['name'])
        except IntegrityError as ie:
            print(ie)  # todo handle
        return int(self._select(Table.COUNTRY, where_equals=('name', name.lower()))[0][0])

    def _insert_threat_actor(self, name: str, method: str | None = None) -> int:
        """
        Insert threat_actor

        :param name: Name of threat_actor
        :param method: class of actor (malware, botnet, etc)
        :return: ID of threat_actor
        """
        # insert if dne
        try:
            self._insert(Table.THREAT_ACTOR, [name.lower(), method], columns=['name', 'class'])
        except IntegrityError as ie:
            print(ie)  # todo handle
        return int(self._select(Table.THREAT_ACTOR, where_equals=('name', name.lower()))[0][0])

    def _insert_threat_group(self, name: str) -> int:
        """
        Insert threat_group

        :param name: Name of threat_group
        :return: ID of threat_group
        """
        # insert if dne
        try:
            self._insert(Table.THREAT_GROUP, [name.lower()], columns=['name'])
        except IntegrityError as ie:
            print(ie)  # todo handle
        return int(self._select(Table.THREAT_GROUP, where_equals=('name', name.lower()))[0][0])

    def _insert_cve(self, cve_id: str) -> str:
        """
        Insert new CVE

        :param cve_id: CVE to add
        :return: CVE id
        """
        # insert if dne
        try:
            self._insert(Table.CVE, [cve_id.upper()], columns=['cve_id'])
        except IntegrityError as ie:
            print(ie)  # todo handle
        return cve_id.upper()

    def _insert_cwe(self, cwe_id: str) -> str:
        """
        Insert new CWE

        :param cwe_id: CWE to add
        :return: CWE id
        """
        # insert if dne
        try:
            self._insert(Table.CWE, [cwe_id.upper()], columns=['cwe_id'])
        except IntegrityError as ie:
            print(ie)  # todo handle
        return cwe_id.upper()

    #
    # PUBLIC READ
    #

    def get_all_unprocessed_cves(self) -> List[str]:
        """
        Get all CVEs in the database
        """
        return [entry[0] for entry in self._select(Table.CVE, ['cve_id'], where_equals=('searched_nvd', '0'))]

    def search(self, entity: Table, keyword: str) -> SearchResult:
        pass

    #
    # PUBLIC UPDATE
    #

    def associate_campaign_to_country(self, campaign_name: str, country_name: str, source: str) -> None:
        """
        Associate a campaign to a country

        :param campaign_name: Name of campaign
        :param country_name: Name of country
        :param source: Source of association
        """
        campaign_id = self._insert_campaign(campaign_name)
        country_id = self._insert_country(country_name)
        try:
            self._insert(Association.CAMPAIGN__COUNTRY, [campaign_id, country_id, source])
        except IntegrityError as ie:
            print(ie)  # todo handle

    def associate_campaign_to_threat_actor(self, campaign_name: str, threat_actor_name: str, source: str) -> None:
        """
        Associate a campaign to a threat actor
        
        :param campaign_name: Name of campaign
        :param threat_actor_name: Name of threat actor
        :param source: Source of association
        """
        campaign_id = self._insert_campaign(campaign_name)
        threat_actor_id = self._insert_threat_actor(threat_actor_name)
        try:
            self._insert(Association.CAMPAIGN__THREAT_ACTOR, [campaign_id, threat_actor_id, source])
        except IntegrityError as ie:
            print(ie)  # todo handle

    def associate_campaign_to_threat_group(self, campaign_name: str, threat_group_name: str, source: str) -> None:
        """
        Associate a campaign to a threat group
        
        :param campaign_name: Name of campaign
        :param threat_group_name: Name of threat group
        :param source: Source of association
        """
        campaign_id = self._insert_campaign(campaign_name)
        threat_group_id = self._insert_threat_group(threat_group_name)
        try:
            self._insert(Association.CAMPAIGN__THREAT_GROUP, [campaign_id, threat_group_id, source])
        except IntegrityError as ie:
            print(ie)  # todo handle

    def associate_country_to_threat_actor(self, country_name: str, threat_actor_name: str, source: str) -> None:
        """
        Associate a country to a threat actor
        
        :param country_name: Name of county
        :param threat_actor_name: Name of threat actor
        :param source: Source of association
        """
        country_id = self._insert_country(country_name)
        threat_actor_id = self._insert_threat_actor(threat_actor_name)
        try:
            self._insert(Association.COUNTRY__THREAT_ACTOR, [country_id, threat_actor_id, source])
        except IntegrityError as ie:
            print(ie)  # todo handle

    def associate_country_to_threat_group(self, country_name: str, threat_group_name: str, source: str) -> None:
        """
        Associate a country to a threat group
        
        :param country_name: Name of country
        :param threat_group_name: Name of threat group
        :param source: Source of association
        """
        country_id = self._insert_country(country_name)
        threat_group_id = self._insert_threat_group(threat_group_name)
        try:
            self._insert(Association.COUNTRY__THREAT_GROUP, [country_id, threat_group_id, source])
        except IntegrityError as ie:
            print(ie)  # todo handle

    def associate_threat_group_to_cve(self, threat_group_name: str, cve_id: str, source: str) -> None:
        """
        Associate a threat group to a CVE
        
        :param threat_group_name: Name of threat group
        :param cve_id: CVE
        :param source: Source of association
        """
        threat_group_id = self._insert_threat_group(threat_group_name)
        cve_id = self._insert_cve(cve_id)
        try:
            self._insert(Association.THREAT_GROUP__CVE, [threat_group_id, cve_id, source])
        except IntegrityError as ie:
            print(ie)  # todo handle

    def associate_threat_group_to_threat_actor(self, threat_group_name: str, threat_actor_name: str,
                                               source: str) -> None:
        """
        Associate a threat group to a threat actor

        :param threat_group_name: Name of threat group
        :param threat_actor_name: Name of threat actor
        :param source: Source of association
        """
        threat_group_id = self._insert_threat_group(threat_group_name)
        threat_actor_id = self._insert_threat_actor(threat_actor_name)
        try:
            self._insert(Association.THREAT_GROUP__THREAT_ACTOR, [threat_group_id, threat_actor_id, source])
        except IntegrityError as ie:
            print(ie)  # todo handle

    def associate_threat_actor_to_cve(self, threat_actor_name: str, cve_id: str, source: str) -> None:
        """
        Associate a threat actor to a CVE

        :param threat_actor_name: Name of threat actor
        :param cve_id: CVE
        :param source: Source of association
        """
        threat_actor_id = self._insert_threat_actor(threat_actor_name)
        cve_id = self._insert_cve(cve_id)
        try:
            self._insert(Association.THREAT_ACTOR__CVE, [threat_actor_id, cve_id, source])
        except IntegrityError as ie:
            print(ie)  # todo handle

    def associate_cve_to_cwe(self, cve: str, cwe: str, source: str, from_nvd: bool = False) -> None:
        """
        Associate a CVE to a CWE

        :param cve: CVE
        :param cwe: CWE
        :param source: Source of association
        :param from_nvd: Boolean if data was from NVD
        """
        cve_id = self._insert_cve(cve)
        cwe_id = self._insert_cwe(cwe)
        try:
            self._insert(Association.CVE__CWE, [cve_id, cwe_id, source])
        except IntegrityError as ie:
            print(ie)  # todo handle
        # mark as searched if from nvd
        if from_nvd:
            self._update(Table.CVE, [('searched_nvd', '1')], where_equals=('cve_id', cve_id))

    #
    # UTIL
    #

    def get_association_method(self, association: Association) -> Callable[[str, str, str], None]:
        """
        Get the association method of adding a new association to the database

        :param association: Association to get the method for
        :return: Corresponding association method
        """
        match association:
            case Association.CAMPAIGN__COUNTRY:
                return self.associate_campaign_to_country
            case Association.CAMPAIGN__THREAT_ACTOR:
                return self.associate_campaign_to_threat_actor
            case Association.COUNTRY__THREAT_ACTOR:
                return self.associate_country_to_threat_actor
            case Association.COUNTRY__THREAT_GROUP:
                return self.associate_country_to_threat_group
            case Association.THREAT_GROUP__CVE:
                return self.associate_threat_group_to_cve
            case Association.THREAT_GROUP__THREAT_ACTOR:
                return self.associate_threat_group_to_threat_actor
            case Association.THREAT_ACTOR__CVE:
                return self.associate_threat_actor_to_cve
            case Association.CVE__CWE:
                return self.associate_cve_to_cwe
            case _:
                raise ValueError(f"Unsupported association: {association}")
