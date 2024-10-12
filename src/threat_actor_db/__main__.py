"""
File: __main.py__
Description: Main Program that loads env vars and launches database

@author Derek Garcia
"""
import argparse
import csv
from argparse import ArgumentParser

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


def _execute(database: ThreatActorDatabase, args: argparse.Namespace) -> None:
    """
    Execute a command in the database

    :param database: Threat Actor Database
    :param args: args to get command detatils from
    """
    match args.command:
        # Load data into db
        case 'load':
            _associate_x_to_y(database, args.datasource, Association(args.association))
            if args.update:
                _nvd_associate_cve_to_cwe(database)
        # Update cve and cwe mappings with nvd data
        case 'update':
            _nvd_associate_cve_to_cwe(database)
        # TODO
        # case 'search':
        #     result = db.search(args.campaign, args.country, args.threat_group, args.threat_actor, args.cve, args.cwe)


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
