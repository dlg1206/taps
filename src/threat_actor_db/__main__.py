"""
File: __main.py__
Description: Main Program that loads env vars and launches database

@author Derek Garcia
"""
import argparse
import asyncio
import csv
import os
from argparse import ArgumentParser

from db.database import ThreatActorDatabase, Association
from log.logger import Level, logger
from mitre.search import fetch_technical_impacts
from nvd.search import get_cwe_ids, get_query_time_estimate


async def _nvd_associate_cve_to_cwe(database: ThreatActorDatabase) -> None:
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
        result = get_cwe_ids(cve_id)
        # skip if something went wrong
        if result is None:
            continue
        # add all cwes found in the result if found
        for cwe_id in result.cwe_ids:
            # get technical impacts if new cwe
            if not database.has_cwe(cwe_id):
                [database.associate_cwe_to_technical_impact(cwe_id, ti)
                 for ti in await fetch_technical_impacts(cwe_id) if ti is not None]
            # associate cve to cwe
            database.associate_cve_to_cwe(cve_id, cwe_id, result.source, True)

    logger.info(f"Queried NVD for CWEs")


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
        logger.info(f"Loading {association.name} associations from {datasource}")
        for row in logger.get_data_queue([r for r in csv.reader(file)], "Loading associations", "association"):
            add_association_method(row[0].strip(), row[1].strip(), row[2].strip())
    logger.info(f"Loaded {association.name} associations from {datasource}")


def _bulk_associate_x_to_y(database: ThreatActorDatabase, root: str) -> None:
    logger.debug_msg(f"Processing {root}")
    for root, dirs, files in os.walk(root):
        for file in files:
            # skip non csvs
            if not (file.endswith('.csv')):
                continue
            try:
                association = Association(file.split('.csv')[0])
                _associate_x_to_y(database, os.path.join(root, file), association)
            except ValueError:
                logger.error_msg("Skipping", exception=ValueError(f"{file} is an unknown association type"))


def _execute(database: ThreatActorDatabase, args: argparse.Namespace) -> None:
    """
    Execute a command in the database

    :param database: Threat Actor Database
    :param args: args to get command details from
    """
    match args.command:
        # Load data into db
        case 'load':
            _bulk_associate_x_to_y(database, args.datasource)
            if args.update:
                asyncio.run(_nvd_associate_cve_to_cwe(database))
        # Update cve and cwe mappings with nvd data
        case 'update':
            asyncio.run(_nvd_associate_cve_to_cwe(database))
        case 'search':
            # todo
            pass


def _launch_cli(database: ThreatActorDatabase) -> None:
    """
    Launch a command line interface for interacting with the database

    :param database: Threat Actor Database
    """
    print("Welcome to the cli")
    cli_parser = _create_parser(True)
    print(f"{cli_parser.print_help()}")
    # Get commands
    while True:
        commands = input("> ").split(' ')
        # exit on 'exit' keyword
        if len(commands) == 1 and commands[0] == 'exit':
            break
        try:
            args = cli_parser.parse_args(commands)
            _execute(database, args)
        except SystemExit:
            print("\n")  # skip a few lines not to overlap with stderr

    print("done")


def _create_parser(for_cli_loop: bool = False) -> ArgumentParser:
    """
    Create the Arg parser

    :param for_cli_loop: Boolean if for CLI loop, excludes commands if true (Default: False)
    :return: Arg parser
    """
    parser = argparse.ArgumentParser(
        description="Database threat actors associated CVEs",
        prog="" if for_cli_loop else "threat_actor_db"
    )

    if not for_cli_loop:
        # add the initial db arg
        parser.add_argument('database',
                            type=str,
                            metavar="<database file>",
                            help="Path to database file to create or use")
        parser.add_argument('-l', '--log-level',
                            metavar="<log level>",
                            choices=[Level.INFO.name, Level.DEBUG.name, Level.ERROR.name],
                            help=f"Set log level (Default: INFO) ({[Level.INFO.name, Level.DEBUG.name, Level.ERROR.name]})",
                            default=Level.INFO.name)
        parser.add_argument('-s', '--silent',
                            action='store_true',
                            help='Run in silent mode',
                            default=False)

    # Create subparsers for different commands
    commands = parser.add_subparsers(dest='command', required=True)

    if not for_cli_loop:
        # to prevent opening shells within shells
        commands.add_parser('cli', help='Launch CLI to interact with the database')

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

    # load.add_argument('association',
    #                   help=f'Type of association to load ({[member.value for member in Association]})',
    #                   metavar='<association>',
    #                   choices=[member.value for member in Association],
    #                   required=False)

    load.add_argument('datasource',
                      help="Root directory of the csvs to load",
                      metavar='<path>')

    load.add_argument('-u', '--update',
                      help='Search NVD to associate stored CVEs with CWEs',
                      action='store_true',
                      default=False)

    # Search command
    # TODO
    # search = commands.add_parser('search', help='Create a profile of a threat actor entity')
    # # filters
    # search.add_argument('-ca', '--campaign',
    #                     help='Name of campaign to include in profile',
    #                     metavar='<name>')
    # search.add_argument('-co', '--country',
    #                     help='Name of country to include in profile',
    #                     metavar='<name>')
    # search.add_argument('-tg', '--threat-group',
    #                     help='Name of threat group to include in profile',
    #                     metavar='<name>')
    # search.add_argument('-ta', '--threat-actor',
    #                     help='Name of threat actor to include in profile',
    #                     metavar='<name>')
    # search.add_argument('-cve', '--cve',
    #                     help='CVE to include in profile',
    #                     metavar='<cve id>')
    # search.add_argument('-cwe', '--cwe',
    #                     help='CWE to include in profile',
    #                     metavar='<cve id>')
    return parser


def main() -> None:
    """
    Parse initial arguments and execute commands
    """
    args = _create_parser().parse_args()
    # set logging level
    if args.silent:
        # silent override all
        logger.set_log_level(Level.SILENT)
    elif args.log_level is not None:
        # else update if option
        logger.set_log_level(args.log_level)

    # create command
    db = ThreatActorDatabase(args.database, force_rebuild=args.force if args.command == 'create' else False)
    if args.command == 'cli':
        # launch the cli
        _launch_cli(db)
    else:
        # else just execute the single command
        _execute(db, args)


if __name__ == '__main__':
    main()
