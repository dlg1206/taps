"""
File: threat_actor_database.py

Description: Specialized interface for abstracting Neo4j commands to the database

@author Derek Garcia
"""
import re
from datetime import datetime
from typing import List, Literal

from db.database import Neo4jDatabase
from db.entity import Node, NodeType, RelationshipType, Relationship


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
        cve_node = Node.create(NodeType.CVE, {
            'id': cve_id,
            'description': description,
            'last_queried': last_queried,
            'source': source})
        self.insert_node(cve_node, True)

        # Add CWE relationships
        for cwe_id in cwes:
            # insert cwe and relationship
            cwe_node = Node.create(NodeType.CWE, {'id': cwe_id})
            self.insert_relationship(cve_node,
                                     cve_node.create_relationship_to(cwe_node.type, RelationshipType.HAS_WEAKNESS),
                                     cwe_node)
            # insert inverse
            self.insert_relationship(cwe_node,
                                     cwe_node.create_relationship_to(cve_node.type, RelationshipType.WEAKNESS_OF),
                                     cve_node)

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

        cwe_node = Node.create(NodeType.CWE, {
            'id': cwe_id,
            'name': name,
            'description': description,
            'abstraction': abstraction,
            'structure': structure,
            'modes_of_introduction': modes_of_introduction,
            'likelihood_of_exploit': likelihood_of_exploit,
            'last_queried': last_queried})
        self.insert_node(cwe_node, True)

        # Add CC relationships
        for cc in common_consequences:
            cc_node = Node.create(NodeType.CONSEQUENCE,
                                  {'id': hash(cc), 'scopes': cc.scopes, 'impacts': cc.impacts})
            # insert cwe and cc
            self.insert_relationship(cwe_node,
                                     cwe_node.create_relationship_to(cc_node.type, RelationshipType.HAS_CONSEQUENCE),
                                     cc_node)

        # Add RW relationships
        for rw in related_weaknesses:
            # convert to caps snake case
            rel_type_str = re.sub(r'(?<!^)(?=[A-Z])', '_', rw.nature).upper()
            rel = Relationship.create(NodeType.CWE,
                                      RelationshipType(rel_type_str),
                                      NodeType.CWE,
                                      {'view_id': rw.view_id, 'ordinal': rw.ordinal})
            # insert cwe and rw
            self.insert_relationship(cwe_node, rel, Node.create(NodeType.CWE, {'id': rw.cwe_id}))

    def insert_csaf(self,
                    csaf_id: str,
                    title: str,
                    initial_release_date: datetime,
                    current_release_date: datetime,
                    summary: str,
                    git_commit: str,
                    last_queried: datetime,
                    source: str,
                    referenced_cves: List[str]) -> None:
        """
        Insert a CISA CSAF into the database


        :param csaf_id: ID of CSAF
        :param title: Title of advisory
        :param initial_release_date: Initial release of advisory
        :param current_release_date: Latest release of the advisory
        :param summary: Summary of the advisory
        :param git_commit: Commit of CISA CSAF repo this CSAF was sourced from
        :param last_queried: Last queried from the repo
        :param source: GitHub URL of the CSAF
        :param referenced_cves: List of CVEs referenced in this CSAF
        """

        csaf_node = Node.create(NodeType.CISA_CSAF, {
            'id': csaf_id,
            'title': title,
            'initial_release_date': initial_release_date,
            'current_release_date': current_release_date,
            'summary': summary,
            'git_commit': git_commit,
            'last_queried': last_queried,
            'source': source,
        })
        self.insert_node(csaf_node, True)

        # add CVE relationships
        for cve in referenced_cves:
            cve_node = Node.create(NodeType.CVE, {'id': cve})
            # insert csaf to cve
            rel = csaf_node.create_relationship_to(cve_node.type, RelationshipType.REFERENCES)
            self.insert_relationship(csaf_node, rel, cve_node)

    def insert_report(self,
                      report_type: Literal["ADVISORY", "ANALYSIS"],
                      report_id: str,
                      last_updated: datetime,
                      stix_json_url: str | None,
                      content: str,
                      last_queried: datetime,
                      source: str,
                      referenced_cves: List[str]) -> None:
        """
        Insert a CISA Advisory or Analysis into the database

        :param report_type: Type of the report (Advisory or Analysis)
        :param report_id: ID of the advisory
        :param last_updated: Title of advisory
        :param stix_json_url: Optional URL to the STIX JSON document iff exists
        :param content: Content of the report
        :param last_queried: Last queried from the url
        :param source: Link to CISA article
        :param referenced_cves: List of CVEs referenced in this advisory
        """
        node_type = NodeType.CISA_ADVISORY if report_type == 'ADVISORY' else NodeType.CISA_ANALYSIS
        advisory_node = Node.create(node_type, {
            'id': report_id,
            'last_updated': last_updated,
            'stix_json_url': stix_json_url,
            'content': content,
            'last_queried': last_queried,
            'source': source,
        })
        self.insert_node(advisory_node, True)

        # add CVE relationships
        for cve in referenced_cves:
            cve_node = Node.create(NodeType.CVE, {'id': cve})
            # insert advisory to cve
            rel = advisory_node.create_relationship_to(cve_node.type, RelationshipType.REFERENCES)
            self.insert_relationship(advisory_node, rel, cve_node)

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

    def get_all_csaf_ids(self, commit: str = None) -> List[str]:
        """
        Get all CSAF ids from the database

        :param commit: Get all CSAF IDs that match this commit (Default: None)
        :raises RuntimeError: If attempt to insert using a closed connection
        :return: list of CSAF ids
        """
        # ensure open connection
        if not self._driver:
            raise RuntimeError("Database driver is not initialized")
        # build query
        query = f"MATCH (n:{NodeType.CISA_CSAF.value})"
        if commit:
            query += f" WHERE n.git_commit = '{commit}'"
        query += " RETURN n.id"
        # exe and return results
        with self._driver.session() as session:
            results = session.run(query)
            return [record["n.id"] for record in results]

    def get_all_cisa_report_ids(self, report_type: Literal["ADVISORY", "ANALYSIS"]) -> List[str]:
        """
        Get all CISA report ids from the database

        :param report_type: Type of report to get
        :raises RuntimeError: If attempt to insert using a closed connection
        :return: list of CSAF ids
        """
        # ensure open connection
        if not self._driver:
            raise RuntimeError("Database driver is not initialized")
        node_type = NodeType.CISA_ADVISORY if report_type == 'ADVISORY' else NodeType.CISA_ANALYSIS
        # build query
        query = f"MATCH (n:{node_type.value}) RETURN n.id"
        # exe and return results
        with self._driver.session() as session:
            results = session.run(query)
            return [record["n.id"] for record in results]
