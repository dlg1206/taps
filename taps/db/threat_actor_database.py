"""
File: threat_actor_database.py

Description: Specialized interface for abstracting Neo4j commands to the database

@author Derek Garcia
"""
import re
from datetime import datetime
from typing import List, Tuple

from cisa.dto import CSAF, CISAReport, ReportType
from db.database import Neo4jDatabase
from db.entity import Node, NodeType, RelationshipType, Relationship
from recon.dto import ThreatSource, ThreatActor, Tool
from vuln.dto import CWE, CVE


class ThreatActorDatabase(Neo4jDatabase):
    def __init__(self):
        """
        Create new instance of the interface
        """
        super().__init__()

    def _insert_references(self, root_node: Node, ref_node_type: NodeType, reference_ids: List[str],
                           rel_type: RelationshipType = RelationshipType.REFERENCES) -> None:
        """
        Insert a collection of reference relationships between a node and another
        
        :param root_node: Node that made the reference
        :param ref_node_type: Type of node the root references
        :param reference_ids: List of IDs from the reference node
        :param rel_type: Optional relationship type (Default: REFERENCES)
        """
        for ref_id in reference_ids:
            # insert node and reference to id
            ref_node = Node.create(ref_node_type, {'id': ref_id})
            self.insert_relationship(root_node,
                                     root_node.create_relationship_to(ref_node_type, rel_type),
                                     ref_node)

    def insert_cve(self,
                   cve: CVE,
                   last_queried: datetime,
                   referenced_countries: List[str] = None,
                   referenced_threat_actors: List[str] = None,
                   referenced_tools: List[str] = None) -> None:
        """
        Insert a CVE into the database and any associated CWEs

        :param cve: CVE DTO with data from NVD
        :param last_queried: Time last queried NVD to get this data
        :param referenced_countries: Optional list of countries referenced in the description
        :param referenced_threat_actors: Optional list of Actors referenced in the description
        :param referenced_tools: Optional list of Tools referenced in the description
        """
        cve_node = Node.create(NodeType.CVE, {
            'id': cve.id,
            'cvss': cve.cvss,
            'publish_date': cve.publish_date,
            'description': cve.description,
            'source': cve.source,
            'last_queried': last_queried})
        self.insert_node(cve_node, True)

        # Add CWE relationships
        for cwe_id in cve.cwes:
            # insert cwe and relationship
            cwe_node = Node.create(NodeType.CWE, {'id': cwe_id})
            self.insert_relationship(cve_node,
                                     cve_node.create_relationship_to(cwe_node.type, RelationshipType.HAS_WEAKNESS),
                                     cwe_node)
        # add references if any
        if referenced_countries:
            self._insert_references(cve_node, NodeType.COUNTRY, referenced_countries)
        if referenced_threat_actors:
            self._insert_references(cve_node, NodeType.ACTOR, referenced_threat_actors)
        if referenced_tools:
            self._insert_references(cve_node, NodeType.TOOL, referenced_tools)

    def insert_cwe(self, cwe: CWE, last_queried: datetime) -> None:
        """
        Insert a CWE into the database

        :param cwe: CWE DTO with data to insert
        :param last_queried: Time last queried catalog to get this data
        """

        cwe_node = Node.create(NodeType.CWE, {
            'id': cwe.id,
            'name': cwe.name,
            'description': cwe.description,
            'abstraction': cwe.abstraction,
            'structure': cwe.structure,
            'modes_of_introduction': sorted(cwe.modes_of_introduction),
            'likelihood_of_exploit': cwe.likelihood_of_exploit,
            'last_queried': last_queried})
        self.insert_node(cwe_node, True)

        # Add CC relationships
        common_consequences = sorted(cwe.common_consequences, key=lambda x: (x.scopes, x.impacts))
        for cc in common_consequences:
            cc_node = Node.create(NodeType.CONSEQUENCE,
                                  {'id': hash(cc), 'scopes': cc.scopes, 'impacts': cc.impacts})
            # insert cwe and cc
            self.insert_relationship(cwe_node,
                                     cwe_node.create_relationship_to(cc_node.type, RelationshipType.HAS_CONSEQUENCE),
                                     cc_node)

        # Add RW relationships
        related_weaknesses = sorted(cwe.related_weaknesses, key=lambda x: (x.cwe_id, x.nature, x.view_id, x.ordinal))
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
                    csaf: CSAF,
                    git_commit: str,
                    last_queried: datetime,
                    source: str,
                    article: str,
                    referenced_cves: List[str] = None,
                    referenced_countries: List[str] = None,
                    referenced_threat_actors: List[str] = None,
                    referenced_tools: List[str] = None) -> None:
        """
        Insert a CISA CSAF into the database


        :param csaf: DTO with CSAF details
        :param git_commit: Commit of CISA CSAF repo this CSAF was sourced from
        :param last_queried: Last queried from the repo
        :param source: GitHub URL of the CSAF
        :param article: URL of CISA article about the CSAF
        :param referenced_cves: List of CVEs referenced in this CSAF
        :param referenced_countries: Optional list of countries referenced in the description
        :param referenced_threat_actors: Optional list of Actors referenced in the description
        :param referenced_tools: Optional list of Tools referenced in the description
        """

        csaf_node = Node.create(NodeType.CISA_CSAF, {
            'id': csaf.id,
            'type': csaf.type.value,
            'title': csaf.title,
            'initial_release_date': csaf.initial_release_date,
            'current_release_date': csaf.current_release_date,
            'summary': csaf.summary,
            'git_commit': git_commit,
            'last_queried': last_queried,
            'source': source,
            'article': article
        })
        self.insert_node(csaf_node, True)

        # add references if any
        if referenced_cves:
            self._insert_references(csaf_node, NodeType.CVE, referenced_cves)
        if referenced_countries:
            self._insert_references(csaf_node, NodeType.COUNTRY, referenced_countries)
        if referenced_threat_actors:
            self._insert_references(csaf_node, NodeType.ACTOR, referenced_threat_actors)
        if referenced_tools:
            self._insert_references(csaf_node, NodeType.TOOL, referenced_tools)

    def insert_report(self,
                      report: CISAReport,
                      last_queried: datetime,
                      source: str,
                      referenced_cves: List[str],
                      referenced_countries: List[str] = None,
                      referenced_threat_actors: List[str] = None,
                      referenced_tools: List[str] = None) -> None:
        """
        Insert a CISA Advisory or Analysis into the database

        :param report: DTO with report details
        :param last_queried: Last queried from the url
        :param source: Link to CISA article
        :param referenced_cves: List of CVEs referenced in this advisory
        :param referenced_countries: Optional list of countries referenced in the description
        :param referenced_threat_actors: Optional list of Actors referenced in the description
        :param referenced_tools: Optional list of Tools referenced in the description
        """
        node_type = NodeType.CISA_ADVISORY if report.type == ReportType.ADVISORY else NodeType.CISA_ANALYSIS
        advisory_node = Node.create(node_type, {
            'id': report.id,
            'last_updated': report.last_updated,
            'stix_json_url': report.stix_json_url,
            'content': report.content,
            'last_queried': last_queried,
            'source': source
        })
        self.insert_node(advisory_node, True)

        # add references if any
        if referenced_cves:
            self._insert_references(advisory_node, NodeType.CVE, referenced_cves)
        if referenced_countries:
            self._insert_references(advisory_node, NodeType.COUNTRY, referenced_countries)
        if referenced_threat_actors:
            self._insert_references(advisory_node, NodeType.ACTOR, referenced_threat_actors)
        if referenced_tools:
            self._insert_references(advisory_node, NodeType.TOOL, referenced_tools)

    def insert_threat_group(self,
                            threat_source: ThreatSource,
                            data: ThreatActor | Tool,
                            last_queried: datetime,
                            source: str,
                            referenced_countries: List[str] = None,
                            referenced_tools: List[str] = None) -> None:
        """
        Insert a threat Actor or tool into the database

        :param threat_source: Enum that maps to the corresponding source of the data (MITRE ATT&CK, Unit42, etc)
        :param data: DTO with details
        :param last_queried: Last queried from the url
        :param source: Link to source report
        :param referenced_countries: List of countries referenced in the description
        :param referenced_tools: List of tools referenced in the description
        """
        node_type = NodeType.ACTOR if isinstance(data, ThreatActor) else NodeType.TOOL

        node = Node.create(node_type, {
            'id': data.name,
            f'{threat_source.value}_id': data.id,
            f'{threat_source.value}_description': data.description,
            f'{threat_source.value}_source': source,
            f'{threat_source.value}_last_queried': last_queried,
        })

        self.insert_node(node, True)

        # add aliases
        for alias in data.aliases if data.aliases else []:
            alias_node = Node.create(node_type, {'id': alias})
            # insert cwe and cc
            self.insert_relationship(node,
                                     node.create_relationship_to(node_type, RelationshipType.ALSO_KNOWN_AS,
                                                                 {'sources': source}),
                                     alias_node)

        # add Country relationships
        if referenced_countries:
            self._insert_references(node, NodeType.COUNTRY, referenced_countries)

        # add Tool relationships
        if isinstance(data, ThreatActor) and referenced_tools:
            self._insert_references(node, NodeType.TOOL, referenced_tools, RelationshipType.USED)

    def get_all_cves_ids(self, never_queried: bool = False, of_interest: bool = False) -> List[str]:
        """
        Get all CVE ids from the database

        :param never_queried: Only get the CVEs that have never been queried from the NVD API
        :param of_interest: Only get the CVEs that have been exploited or referenced
        :raises RuntimeError: If attempt to insert using a closed connection
        :return: list of CVE ids
        """
        # ensure open connection
        if not self._driver:
            raise RuntimeError("Database driver is not initialized")
        # build query
        if of_interest:
            query = (f"MATCH (a:{NodeType.ACTOR.value}|{NodeType.TOOL.value})"
                     f"-[r:{RelationshipType.EXPLOITED.value}|{RelationshipType.REFERENCES.value}]->"
                     f"(n:{NodeType.CVE.value})")
        else:
            query = f"MATCH (n:{NodeType.CVE.value})"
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
        query = f"MATCH (n:{NodeType.CWE.value})"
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

    def get_all_cisa_report_ids(self, report_type: ReportType) -> List[str]:
        """
        Get all CISA report ids from the database

        :param report_type: Type of report to get
        :raises RuntimeError: If attempt to insert using a closed connection
        :return: list of CSAF ids
        """
        # ensure open connection
        if not self._driver:
            raise RuntimeError("Database driver is not initialized")
        node_type = NodeType.CISA_ADVISORY if report_type == ReportType.ADVISORY else NodeType.CISA_ANALYSIS
        # build query
        query = f"MATCH (n:{node_type.value}) RETURN n.id"
        # exe and return results
        with self._driver.session() as session:
            results = session.run(query)
            return [record["n.id"] for record in results]

    def get_all_threat_actor_names(self) -> List[str]:
        """
        Get all Threat actor names from the database

        :raises RuntimeError: If attempt to insert using a closed connection
        :return: list of threat actor ids
        """
        # ensure open connection
        if not self._driver:
            raise RuntimeError("Database driver is not initialized")
        # build query
        query = f"MATCH (n:{NodeType.ACTOR.value}) RETURN n.id"
        # exe and return results
        with self._driver.session() as session:
            results = session.run(query)
            return [record["n.id"] for record in results]

    def get_all_tool_names(self) -> List[str]:
        """
        Get all tool names from the database

        :raises RuntimeError: If attempt to insert using a closed connection
        :return: list of tool  ids
        """
        # ensure open connection
        if not self._driver:
            raise RuntimeError("Database driver is not initialized")
        # build query
        query = f"MATCH (n:{NodeType.TOOL.value}) RETURN n.id"
        # exe and return results
        with self._driver.session() as session:
            results = session.run(query)
            return [record["n.id"] for record in results]

    def get_related_cves_cwes(self, node: Node) -> Tuple[
        List[Tuple[str, str]], List[Tuple[str, str]]]:
        """
        Get CVEs and CWEs associated with the provided node

        :param node: Node to get the related CVEs and CWEs for
        :return: 2 lists of CVEs and CWEs and their descriptions
        """
        # ensure open connection
        if not self._driver:
            raise RuntimeError("Database driver is not initialized")
        # build query
        query = f"""
            MATCH (a:{node.type.value})
            -[:{RelationshipType.EXPLOITED.value}|{RelationshipType.REFERENCES.value}]->
            (cv:{NodeType.CVE.value})
            WHERE a.match_id = $node_id
            OPTIONAL MATCH (cv)-[:{RelationshipType.HAS_WEAKNESS.value}]->(cw:{NodeType.CWE.value})
            RETURN cv.id, cv.description, cw.id, cw.description;
            """
        # exe and return results
        cve_tuples = set()
        cwe_tuples = set()
        with self._driver.session() as session:
            results = session.run(query, node_id=node.match_id)
            for record in results:
                cve_tuples.add((record["cv.id"], record["cv.description"]))
                if record["cw.id"]:
                    cwe_tuples.add((record["cw.id"], record["cw.description"]))
        return list(cve_tuples), list(cwe_tuples)

    def get_related_nodes(self, node: Node, other_node_type: NodeType, fields: List[str]) -> List[Tuple[str, ...]]:
        """
        Get nodes associated with the provided node

        :param node: Node to get the related nodes for
        :param other_node_type: Type of the other node
        :param fields: List of field ids to get the content for
        :return: List of other node ids and their descriptions
        """
        # ensure open connection
        if not self._driver:
            raise RuntimeError("Database driver is not initialized")
        # build query
        query = f"""
            MATCH (a:{node.type.value})<-[]->(n:{other_node_type.value})
            WHERE a.match_id = $node_id
            RETURN {", ".join([f'n.{f}' for f in fields])};
            """
        # exe and return results
        with self._driver.session() as session:
            results = session.run(query, node_id=node.match_id)
            return list({tuple(r) for r in results})

    def has(self, node_type: NodeType, node_id: str) -> bool:
        """
        Check if the given node id exists in the database

        :param node_type: Node type to search for
        :param node_id: id to search for
        :raises RuntimeError: If attempt to insert using a closed connection
        :return: True if node exists, False otherwise
        """
        # ensure open connection
        if not self._driver:
            raise RuntimeError("Database driver is not initialized")
        # build query
        query = f"MATCH (n:{node_type.value}) WHERE n.id = $node_id RETURN count(n) > 0 AS exists"
        # exe and return results
        with self._driver.session() as session:
            result = session.run(query, node_id=node_id)
            return result.single()["exists"]
