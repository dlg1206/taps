"""
File: __main.py__
Description: Main Program that loads env vars and launches database

@author Derek Garcia
"""
import argparse
import asyncio
from argparse import ArgumentParser

from db.associate import bulk_associate_x_to_y, nvd_associate_cve_to_cwe
from db.database import ThreatActorDatabase
from log.logger import Level, logger


def _execute(database: ThreatActorDatabase, args: argparse.Namespace) -> None:
    """
    Execute a command in the database

    :param database: Threat Actor Database
    :param args: args to get command details from
    """
    match args.command:
        # Load data into db
        case 'load':
            bulk_associate_x_to_y(database, args.datasource)
            if args.update:
                asyncio.run(nvd_associate_cve_to_cwe(database))
        # Update cve and cwe mappings with nvd data
        case 'update':
            asyncio.run(nvd_associate_cve_to_cwe(database))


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
