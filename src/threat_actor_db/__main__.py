"""
File: __main.py__
Description: Main Program that loads env vars and launches database

@author Derek Garcia
"""
import argparse
import csv
from typing import Callable

from db.threat_actor_database import ThreatActorDatabase, Association
from nvd.cwe_search import get_cwe_ids


def _nvd_associate_cve_to_cwe(database: ThreatActorDatabase) -> None:
    """
    Search NVD for associated CWEs and add them to the threat actor database

    :param database: Threat Actor database to update
    """
    cve_ids = database.get_all_unprocessed_cves()
    for result in get_cwe_ids(cve_ids):
        for cwe_id in result.cwe_ids:
            database.associate_cve_to_cwe(result.cve_id, cwe_id, result.source, True)


def _associate_x_to_y(database: ThreatActorDatabase, datasource: str, association: Association) -> None:
    """
    Read data from database and associate them to x and y based on the given association

    :param database: Threat Actor database to update
    :param datasource: Path to csv file containing association data
    :param association: Association type of datasource
    """
    add_association_method = database.get_association_method(association)
    # open CSV and add data
    with open(datasource, mode='r') as file:
        reader = csv.reader(file)
        for row in reader:
            add_association_method(row[0], row[1], row[2])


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
    load.add_argument('datasource',
                      help='CSV datasource to load',
                      metavar='<path>')
    load.add_argument('-a', '--association',
                      help='Type of association to load',
                      metavar='<association>',
                      choices=[member.value for member in Association],
                      required=True)
    load.add_argument('-u', '--update',
                      help='Search NVD to associate stored CVEs with CWEs',
                      action='store_true',
                      default=False)

    # Parse the arguments
    args = parser.parse_args()

    # Create new db
    match args.command:
        case 'create':
            ThreatActorDatabase(args.database, force_rebuild=args.force)
        case 'update':
            _nvd_associate_cve_to_cwe(ThreatActorDatabase(args.database))
        case 'load':
            db = ThreatActorDatabase(args.database)
            _associate_x_to_y(db, args.datasource, Association(args.association))
            if args.update:
                _nvd_associate_cve_to_cwe(db)


if __name__ == '__main__':
    main()
