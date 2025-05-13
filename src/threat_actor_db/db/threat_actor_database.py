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

    def insert_cve(self,
                   cve_id: str,
                   description: str,
                   last_queried: datetime,
                   source: str, cwes: List[str] = None) -> None:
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

    def insert_cwe(self,
                   cwe_id: str,
                   name: str,
                   description: str,
                   abstraction: str,
                   structure: str,
                   modes_of_introduction: List[str],
                   likelihood_of_exploit: str,
                   common_consequences,
                   related_weaknesses,
                   last_queried: datetime) -> None:
        """
        Insert a CWE into the database

        :param cwe_id: The CWE ID to update
        :param name: The name of the CWE
        :param description: The description of the CWE
        :param abstraction: The abstraction of the CWE
        :param structure: The structure of the CWE
        :param modes_of_introduction: The modes of introduction for the CWE
        :param likelihood_of_exploit: The likelihood of exploit of the CWE
        :param common_consequences: Common consequences of the CWE
        :param related_weaknesses: Related weaknesses to the CWE
        :param last_queried: Time last queried catalog to get this data
        """

        node = Node.create(NodeType.CWE, {
            'id': cwe_id,
            'name': name,
            'description': description,
            'abstraction': abstraction,
            'structure': structure,
            'modes_of_introduction': modes_of_introduction,
            'likelihood_of_exploit': likelihood_of_exploit,
            'last_queried': last_queried})
        self.insert_node(node, True)

        # Add CC relationships
        cc_rel_factory = RelationshipFactory(NodeType.CWE.value, NodeType.CONSEQUENCE.value)
        for cc in common_consequences:
            # insert cwe and cc
            cwe_node, rel, cc_node = cc_rel_factory.create_entities(
                {'id': cwe_id},
                {},
                {'scopes': cc.scopes, 'impacts': cc.impacts}
            )
            self.insert_node(cc_node)
            self.insert_relationship(cwe_node, rel, cc_node)

        # Add RW relationships
        rw_rel_factory = RelationshipFactory(NodeType.CWE.value, NodeType.RELATED_WEAKNESS.value)
        for rw in related_weaknesses:
            # insert cwe and rw
            cwe_node, rel, rw_node = rw_rel_factory.create_entities(
                {'id': cwe_id},
                {},
                {'cwe_id': rw.cwe_id, 'nature': rw.nature, 'view_id': rw.view_id, 'ordinal': rw.ordinal}
            )
            self.insert_node(rw_node)
            self.insert_relationship(cwe_node, rel, rw_node)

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

    def get_all_cwes_ids(self, never_queried: bool = False) -> List[str]:
        """
        Get all CWE ids from the database

        :param never_queried: Only get the CWEs that have never been queried from the CWE catalog
        :raises RuntimeError: If attempt to insert using a closed connection
        :return: list of CWE ids
        """
        # ensure open connection
        if not self._driver:
            raise RuntimeError("Database driver is not initialized")
        # build query
        query = "MATCH (n:CWE)"
        if never_queried:
            query += " WHERE n.last_queried IS NULL"
        query += " RETURN n.id"
        # exe and return results
        with self._driver.session() as session:
            results = session.run(query)
            return [record["n.id"] for record in results]
