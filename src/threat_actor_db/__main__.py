"""
File: __main.py__
Description: Main Program that loads env vars and launches database

@author Derek Garcia
"""
import argparse

import yaml

from db.ThreatActorDatabase import ThreatActorDatabase
from nvd.cwe_search import get_cwe_ids


def _upload_threat_actors(threat_actor_file: str, search_for_cwes: bool) -> None:
    """
    Parse threat actor data from yaml file and upload to db

    :param threat_actor_file: File to parse
    :param search_for_cwes: Boolean to search for CWEs in the NVD if true
    """
    threat_actor_db = ThreatActorDatabase("data/db/threat_actor.db")

    # Load the YAML file
    with open(threat_actor_file, 'r') as file:
        data = yaml.safe_load(file)

    # upload CVE data for threat actor
    for actor in data['threat_actors']:
        for cve in actor['cves']:
            threat_actor_db.add_threat_actor(actor['name'], cve['id'], cve['source'])

    # Search NVD for cves if cves to update
    cve_ids = threat_actor_db.get_all_unprocessed_cves()
    if search_for_cwes and len(cve_ids) > 0:
        results = get_cwe_ids(cve_ids)
        # update db
        for cve_id, cwe_ids in results.items():
            for cwe_id in cwe_ids:
                threat_actor_db.add_cwe(cve_id, cwe_id)


def _upload_technical_impact(technical_impacts_file: str) -> None:
    """
    Parse technical impact data from yaml file and upload to db

    :param technical_impacts_file: Path to technical impact
    """
    threat_actor_db = ThreatActorDatabase("data/db/threat_actor.db")

    # Load the YAML file
    with open(technical_impacts_file, 'r') as file:
        data = yaml.safe_load(file)

    # upload technical impact for cwe
    for cwe in data['technical_impact']:
        for impact_id in cwe['cwe']['technical_impact']:
            threat_actor_db.attribute_technical_impact_to_cwe(cwe['cwe']['id'], impact_id)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Database of threat actors and associated CVEs and CWEs')

    threat_actor = parser.add_argument_group(
        title='Add Threat Actors',
        description='Update database with threat actors')
    threat_actor.add_argument("-t", "--threat_actors",
                              help="Path to file with threat actor details",
                              metavar="<path>",
                              required=True)

    threat_actor.add_argument("-c", "--config_cwe",
                              help="Add technical impact data for CWEs",
                              metavar="<path>",
                              required=True)

    threat_actor.add_argument("-u", "--update",
                              help="Query NVD database to search for CWEs",
                              action="store_true",
                              default=False)
    args = parser.parse_args()

    if args.threat_actors:
        _upload_threat_actors(args.threat_actors, args.update)

    if args.config_cwe:
        _upload_technical_impact(args.config_cwe)
