"""
File: __main.py__
Description: Main Program that loads env vars and launches database

@author Derek Garcia
"""
import argparse

from db.threat_actor_database import ThreatActorDatabase
from nvd.cwe_search import get_cwe_ids


def _associate_cve_to_cwe(database: ThreatActorDatabase) -> None:
    """
    Search NVD for associated CWEs and add them to the threat actor database

    :param database: Threat Actor database to update
    """
    cve_ids = database.get_all_unprocessed_cves()
    for result in get_cwe_ids(cve_ids):
        for cwe_id in result.cwe_ids:
            database.associate_cve_to_cwe(result.cve_id, cwe_id, result.source, True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Database threat actors associated CVEs")
    parser.add_argument('database',
                        type=str,
                        metavar="<database file>",
                        help="Path to database file to create or use")

    # Create subparsers for different commands
    commands = parser.add_subparsers(dest='command', required=True)

    # Create command
    create = commands.add_parser('create', help='Create a new database')

    create.add_argument('-f', '--force',
                        action='store_true',
                        help='Overwrite existing database if exists.',
                        default=False)

    # Update command
    commands.add_parser('update', help='Search NVD to associate stored CVEs with CWEs')

    # Load command
    load = commands.add_parser('load', help='Load associate datasource to database')
    load.add_argument('database',
                      type=str,
                      help='The path to database to update')

    # Pase the arguments
    args = parser.parse_args()

    # Create new db
    match args.command:
        case 'create':
            ThreatActorDatabase(args.database, force_rebuild=args.force)
        case 'update':
            _associate_cve_to_cwe(ThreatActorDatabase(args.database))


if __name__ == '__main__':
    main()
