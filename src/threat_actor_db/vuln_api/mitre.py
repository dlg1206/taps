"""
File: mitre.py
Description: Interface to parse MITRE CWE v3.17 catalog

Catalogs can be found here: https://cwe.mitre.org/data/downloads.html

@author Derek Garcia
"""
import os
import xml.etree.ElementTree as et
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List

from db.threat_actor_database import ThreatActorDatabase
from logger import logger

CWE_NAMESPACE = {"cwe": "http://cwe.mitre.org/cwe-7"}

CWE_CATALOG_PATH = f"{os.path.dirname(__file__)}/cwec_v4.17.xml"


@dataclass(frozen=True)
class Consequence:
    scopes: List[str]
    impacts: List[str]

    def __hash__(self):
        """
        Hash contents to ensure identical
        """
        return hash((
            tuple(sorted(self.scopes)),
            tuple(sorted(self.impacts)),
        ))


@dataclass(frozen=True)
class RelatedWeakness:
    cwe_id: str
    nature: str
    view_id: int
    ordinal: str


@dataclass(frozen=True)
class CWE:
    """
    Data from MITRE
    """
    name: str
    description: str
    """
    Abstraction
    https://cwe.mitre.org/documents/cwe_usage/common_terms_cheatsheet.html
    Pillar Weakness:    These are the highest-level weaknesses that cannot be made any more abstract.
    
    Class Weakness:     These are weaknesses that can be described abstractly, 
                        typically independent of any specific language or technology.
    
    Base Weakness:      These weaknesses build on a Class weakness by providing lower-abstraction concepts for two to 
                        three dimensions, although these concepts are still typically associated with groups of specific 
                        languages, technologies, or resources.
    
    Variant Weakness:   These weaknesses build on a Base weakness by linking to an individual type of language, 
                        technology, or resource. They typically cover three or more dimensions.
    
    Compound:           A weakness that results from two or more individual weaknesses being present together.
    """
    abstraction: str
    """
    Structure
    https://cwe.mitre.org/data/reports/chains_and_composites.html
    
    composite:  Combination of two or more separate weaknesses that can create a vulnerability, 
                but only if they all occur all the same time
                
    chain:      A sequence of two or more separate weaknesses that can be closely linked together within software,
                CWE refers to X as "primary" to Y, and Y is "resultant" from X
   
    simple:     Self contained, not dependent on anything else
    """
    structure: str
    modes_of_introduction: List[str]
    likelihood_of_exploit: str
    common_consequences: List[Consequence]
    related_weaknesses: List[RelatedWeakness]


class Client:
    def __init__(self, cwe_catalog_path: str = CWE_CATALOG_PATH):
        """
        Create a new MITRE Client

        :param cwe_catalog_path: Path to CWE catalog
        """
        self._cwe_catalog_path = cwe_catalog_path

    def fetch_weakness(self, cwe_id: str) -> CWE | None:
        """
        Get CWE details from the cwe catalog

        :param cwe_id: A string like "CWE-79", "CWE-89", etc.
        :return: CWE result, None if not in weakness
        """
        # load into memory
        tree = et.parse(self._cwe_catalog_path)
        root = tree.getroot()

        # .	            Refers to the current node (in this case, the root element).
        # //	        Search recursively at any depth from the current node.
        # cwe:Weakness	Look for elements named Weakness in the cwe namespace.
        cwe_data = root.find(f".//cwe:Weakness[@ID='{cwe_id.upper().removeprefix("CWE-")}']", CWE_NAMESPACE)
        # weakness doesn't exist
        if cwe_data is None:
            return None

        # get description
        description_data = cwe_data.find("cwe:Description", CWE_NAMESPACE)
        description = description_data.text if description_data is not None else None

        # get likelihood of exploit
        loe_data = cwe_data.find("cwe:Likelihood_Of_Exploit", CWE_NAMESPACE)
        loe = loe_data.text if loe_data is not None else None

        # parse modes_of_introduction
        modes_of_introduction = []
        moi_data = cwe_data.find('cwe:Modes_Of_Introduction', CWE_NAMESPACE)
        if moi_data is not None:
            for i in moi_data.findall("cwe:Introduction", CWE_NAMESPACE):
                phase = i.find("cwe:Phase", CWE_NAMESPACE)
                if phase is not None:
                    modes_of_introduction.append(phase.text)

        # parse common_consequences
        common_consequences = []
        cc_data = cwe_data.find('cwe:Common_Consequences', CWE_NAMESPACE)
        if cc_data is not None:
            for consequence in cc_data.findall('cwe:Consequence', CWE_NAMESPACE):
                scopes = [s.text for s in consequence.findall('cwe:Scope', CWE_NAMESPACE) if s.text]
                impacts = [i.text for i in consequence.findall('cwe:Impact', CWE_NAMESPACE)]
                common_consequences.append(Consequence(scopes, impacts))

        # parse related_weaknesses
        related_weaknesses = []
        rw_data = cwe_data.find('cwe:Related_Weaknesses', CWE_NAMESPACE)
        if rw_data is not None:
            for weakness in rw_data.findall('cwe:Related_Weakness', CWE_NAMESPACE):
                cwe_id_num = weakness.get('CWE_ID')
                vuln_id_num = weakness.get('View_ID')
                related_weaknesses.append(RelatedWeakness(
                    f"CWE-{cwe_id_num}" if cwe_id_num else None,
                    weakness.get('Nature'),
                    int(vuln_id_num) if vuln_id_num else None,
                    weakness.get('Ordinal')
                ))
        # build CWE DTO
        return CWE(
            name=cwe_data.get('Name'),
            description=description,
            abstraction=cwe_data.get('Abstraction'),
            structure=cwe_data.get('Structure'),
            modes_of_introduction=sorted(modes_of_introduction),
            likelihood_of_exploit=loe,
            common_consequences=sorted(common_consequences, key=lambda x: (x.scopes, x.impacts)),
            related_weaknesses=sorted(related_weaknesses, key=lambda x: (x.cwe_id, x.nature, x.view_id, x.ordinal))
        )


def update_database(database: ThreatActorDatabase, force_update: bool = False) -> None:
    """
    Update the database with CWE data

    :param database: The database to update
    :param force_update: Overwrite existing data (Default: False)
    """
    mitre_client = Client(CWE_CATALOG_PATH)  # todo - pass path
    # get cwes
    cwe_ids_to_update = database.get_all_cwes_ids(not force_update)  # if !forced, only get ids that need update

    # get and save data
    for cwe_id in logger.get_data_queue(cwe_ids_to_update, "Querying CWE Catalog", "CWE"):
        w = mitre_client.fetch_weakness(cwe_id)
        if w:
            database.insert_cwe(cwe_id, w.name, w.description, w.abstraction, w.structure,
                                w.modes_of_introduction, w.likelihood_of_exploit,
                                w.common_consequences, w.related_weaknesses, datetime.now(timezone.utc))
        logger.debug_msg(f"Updated '{cwe_id}'")
    logger.info(f"Updated {len(cwe_ids_to_update)} CWEs")
