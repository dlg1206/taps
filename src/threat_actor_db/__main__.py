"""
File: __main.py__
Description: Main Program that loads env vars and launches database

@author Derek Garcia
"""
import argparse

import yaml

from db.threat_actor_database import ThreatActorDatabase
from nvd.cwe_search import get_cwe_ids


def main() -> None:
    parser = argparse.ArgumentParser(description="Database threat actors associated CVEs")

    # Create subparsers for different commands
    commands = parser.add_subparsers(dest='command', required=True)

    # Create command
    create = commands.add_parser('create', help='Create a new database')
    create.add_argument('path',
                        type=str,
                        help='The path where the database will be created')
    create.add_argument('-f', '--force',
                        action='store_true',
                        help='Overwrite existing database if exists.',
                        default=False)

    # Pase the arguments
    args = parser.parse_args()

    # Create new db
    if args.command == 'create':
        ThreatActorDatabase(args.path, force_rebuild=args.force)


if __name__ == '__main__':
    main()
