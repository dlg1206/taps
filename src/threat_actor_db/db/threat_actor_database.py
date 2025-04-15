# Standard Lib
# -- None --

# Third Party
# -- None --

# Local
# -- None __

"""
File: threat_actor_database.py

Description: Specialized interface for abstracting Neo4j commands to the database

@author Derek Garcia
"""
from typing import List

from db.database import Neo4jDatabase


class ThreatActorDatabase(Neo4jDatabase):
    def __init__(self):
        """
        Create new instance of the interface
        """
        super().__init__()

    def get_all_cves_ids(self, never_queried: bool = False) -> List[str]:
        """
        Get all CVE ids from the database

        :param never_queried: Get the CVEs that have never been queried from the NVD API
        :raises RuntimeError: If attempt to insert using a closed connection
        :return: list of CVE ids
        """
        # ensure open connection
        if not self._driver:
            raise RuntimeError("Database driver is not initialized")
        # build query
        query = "MATCH (n:CVE)"
        if never_queried:
            query += " WHERE n.last_queried IS NULL"
        query += " RETURN n.id"
        # exe and return results
        with self._driver.session() as session:
            results = session.run(query)
            return [record["n.id"] for record in results]



