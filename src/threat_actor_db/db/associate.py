"""
File: associate.py
Description: Associate items together in the database

@author Derek Garcia
"""
import csv
import os

from db.threat_actor_database import ThreatActorDatabase
from db.threat_actor_tables import DataAssociation
from log.logger import logger
from mitre.search import fetch_cwe
from nvd.search import fetch_cve, get_query_time_estimate


def _associate_x_to_y(database: ThreatActorDatabase, datasource: str, association: DataAssociation) -> None:
    """
    Read data from database and associate them to x and y based on the given association

    :param database: Threat Actor database to update
    :param datasource: Path to csv file containing association data
    :param association: Association type of datasource
    """
    add_association_method = database.get_association_method(association)
    # open CSV and add data
    with open(datasource, mode='r') as file:
        logger.info(f"Loading {association.name} associations from {datasource}")
        for row in logger.get_data_queue([r for r in csv.reader(file)], "Loading associations", "association"):
            add_association_method(row[0].strip(), row[1].strip(), row[2].strip())
    logger.info(f"Loaded {association.name} associations from {datasource}")


async def nvd_associate_cve_to_cwe(database: ThreatActorDatabase) -> None:
    """
    Search NVD for associated CWEs and add them to the threat actor database

    :param database: Threat Actor database to update
    """
    logger.info(f"Querying NVD for CWEs")
    cve_ids = database.get_all_unprocessed_cves()
    h, m, s = get_query_time_estimate(len(cve_ids))
    logger.info(f"Estimated NVD query time: {h:02d}:{m:02d}:{s:02d}")

    # query for each cve
    for cve_id in logger.get_data_queue(cve_ids, 'Querying NVD', 'CVE'):
        cve_data = fetch_cve(cve_id)
        # skip if something went wrong
        if cve_data is None:
            database.set_cve(cve_id, '', '', -1)
            continue
        database.set_cve(cve_id, cve_data.description, cve_data.source, 1)
        # add all cwes found in the result if found
        for cwe_id in cve_data.cwes:
            # get technical impacts if new cwe
            if not database.has_cwe(cwe_id):
                cwe_data = await fetch_cwe(cwe_id)
                if not cwe_data:
                    continue
                database.insert_cwe(cwe_id, cwe_data.usage, cwe_data.description, cwe_data.source)
                [database.associate_cwe_technical_impact(cwe_id, ti, cwe_data.source)
                 for ti in cwe_data.technical_impacts if ti is not None]
            # associate cve to cwe
            database.associate_cve_cwe(cve_id, cwe_id, cve_data.source)

    logger.info(f"Queried NVD for CWEs")


def bulk_associate_x_to_y(database: ThreatActorDatabase, root: str) -> None:
    logger.debug_msg(f"Processing {root}")
    for root, dirs, files in os.walk(root):
        for file in files:
            # skip non csvs
            if not (file.endswith('.csv')):
                continue
            try:
                association = DataAssociation(file.split('.csv')[0])
                _associate_x_to_y(database, os.path.join(root, file), association)
            except ValueError:
                logger.error_msg(f"'{file}' is an unknown association type, skipping", exception=ValueError())
