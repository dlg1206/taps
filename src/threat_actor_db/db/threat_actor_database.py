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
from datetime import datetime
from typing import List

from db.database import Neo4jDatabase
from db.entity import Node, NodeType, RelationshipFactory


class ThreatActorDatabase(Neo4jDatabase):
    def __init__(self):
        """
        Create new instance of the interface
        """
        super().__init__()

    def insert_cve(self, cve_id: str, description: str, last_queried: datetime, source: str,
                   cwes: List[str] = None) -> None:
        """
        Insert a CVE into the database and any associated CWEs

        :param cve_id: The CVE ID to update
        :param description: Description of CVE
        :param last_queried: Time last queried NVD to get this data
        :param source: API source of the data
        :param cwes: CWEs associated with this CVE, if any
        """
        node = Node.create(NodeType.CVE, {
            'id': cve_id,
            'description': description,
            'last_queried': last_queried,
            'source': source})
        self.insert_node(node, True)

        # Add CWE relationships
        rel_factory = RelationshipFactory(NodeType.CVE.value, NodeType.CWE.value)
        for cwe_id in cwes:
            # insert cwe and relationship
            cve_node, rel, cwe_node = rel_factory.create_entities({'id': cve_id}, {}, {'id': cwe_id})
            self.insert_node(cwe_node)
            self.insert_relationship(cve_node, rel, cwe_node)
            # insert inverse
            self.insert_relationship(*rel_factory.create_entities({'id': cve_id}, {}, {'id': cwe_id}, reverse=True))

    def get_all_cves_ids(self, never_queried: bool = False) -> List[str]:
        """
        Get all CVE ids from the database

        :param never_queried: Only get the CVEs that have never been queried from the NVD API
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
