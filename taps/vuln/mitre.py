"""
File: mitre.py
Description: Interface to parse MITRE CWE v3.17 catalog

Catalogs can be found here: https://cwe.mitre.org/data/downloads.html

@author Derek Garcia
"""
import xml.etree.ElementTree as et
from datetime import datetime, timezone

from taps_shared.logger import logger

from db.threat_actor_database import ThreatActorDatabase
<<<<<<<< HEAD:taps-db/taps_db/vuln/mitre.py
========
from util.logger import logger
>>>>>>>> 37342e3 (Merge branch 'feature/ollama-infra'):taps/vuln/mitre.py
from vuln.dto import CWE, Consequence, RelatedWeakness

CWE_NAMESPACE = {"cwe": "http://cwe.mitre.org/cwe-7"}


class Client:
    def __init__(self, cwe_catalog_path: str):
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
            id=cwe_id,
            name=cwe_data.get('Name'),
            description=description,
            abstraction=cwe_data.get('Abstraction'),
            structure=cwe_data.get('Structure'),
            modes_of_introduction=modes_of_introduction,
            likelihood_of_exploit=loe,
            common_consequences=common_consequences,
            related_weaknesses=related_weaknesses
        )


def update_database(database: ThreatActorDatabase, cwe_catalog_path: str, force_update: bool = False) -> None:
    """
    Update the database with CWE data

    :param database: The database to update
    :cwe_catalog_path: Path to CWE catalog
    :param force_update: Overwrite existing data (Default: False)
    """
    mitre_client = Client(cwe_catalog_path)
    # get cwes
    cwe_ids_to_update = database.get_all_cwes_ids(not force_update)  # if !forced, only get ids that need update

    # get and save data
    for cwe_id in logger.get_data_queue(cwe_ids_to_update, "Querying CWE Catalog", "CWE"):
        cwe = mitre_client.fetch_weakness(cwe_id)
        if cwe:
            database.insert_cwe(cwe, datetime.now(timezone.utc))
        logger.debug_msg(f"Updated '{cwe_id}'")
    logger.info(f"Updated {len(cwe_ids_to_update)} CWEs")
