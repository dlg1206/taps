"""
File: __main.py__
Description: Main Program that loads env vars and launches database

@author Derek Garcia
"""
import argparse
import yaml

from db.ThreatActorDatabase import ThreatActorDatabase


def _upload_threat_actors(threat_actor_file: str) -> None:
    """
    Parse threat actor data from yaml file and upload to db

    :param threat_actor_file: File to parse
    """
    threat_actor_db = ThreatActorDatabase()

    # Load the YAML file
    with open(threat_actor_file, 'r') as file:
        data = yaml.safe_load(file)

    # upload CVE data for threat actor
    for actor in data['threat_actors']:
        for cve in actor['cves']:
            threat_actor_db.add_threat_actor(actor['name'], cve['id'], cve['source'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Database of threat actors and associated CVEs and CWEs')

    threat_actor = parser.add_argument_group(
        title='Add Threat Actors',
        description='Update database with threat actors')
    threat_actor.add_argument("-t", "--threat_actors",
                              help="Path to file with threat actor details",
                              metavar="<path>",
                              required=True)
    args = parser.parse_args()

    if args.threat_actors:
        _upload_threat_actors(args.threat_actors)
