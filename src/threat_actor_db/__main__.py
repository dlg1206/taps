"""
File: __main.py__
Description: Main Program that loads env vars and launches database

@author Derek Garcia
"""
import argparse
import asyncio
import sys
from argparse import ArgumentParser

from sqlite_web import sqlite_web as server

from db.associate import bulk_associate_x_to_y, nvd_associate_cve_to_cwe
from db.threat_actor_database import ThreatActorDatabase
from log.logger import Level, logger

PROG_NAME = 'threat_actor_db'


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
        # launch sqlite_web server as a gui
        case 'server':
            # strip '
            sqlite_web_args = [arg.strip("'") for arg in args.sqlite_web_args] if args.sqlite_web_args else []
            sys.argv = [f"{PROG_NAME} <database file> server"]
            # just get help if requested
            if len(sqlite_web_args) == 1 and (sqlite_web_args[0] == "-h" or sqlite_web_args[0] == "--help"):
                sys.argv += sqlite_web_args
            else:
                # else launch server w/ args
                sys.argv += sqlite_web_args + [database.db_location]
            server.main()


def _create_parser() -> ArgumentParser:
    """
    Create the Arg parser

    :return: Arg parser
    """
    parser = argparse.ArgumentParser(
        description="Database threat actors associated CVEs",
        prog=PROG_NAME
    )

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

    # Create command
    create = commands.add_parser('create',
                                 help='Create a new database',
                                 description='Create a new database')
    create.add_argument('-f', '--force',
                        action='store_true',
                        help='Overwrite existing database if exists.',
                        default=False)

    # Update command
    commands.add_parser('update',
                        help='Search NVD to associate stored CVEs with CWEs',
                        description='Search NVD to associate stored CVEs with CWEs')

    # Load command
    load = commands.add_parser('load',
                               help='Load associate datasource to database',
                               description='Load associate datasource to database')

    load.add_argument('datasource',
                      help="Root directory of the csvs to load",
                      metavar='<path>')

    load.add_argument('-u', '--update',
                      help='Search NVD to associate stored CVEs with CWEs',
                      action='store_true',
                      default=False)

    # Server command
    server_cmd = commands.add_parser('server',
                                     help='Launch a sqlite_web gui',
                                     description='Launch a sqlite_web gui. For server args, run \'... server \'-h\'\'')
    # Tis a pain, but done because otherwise they get parsed as flags
    server_cmd.add_argument('sqlite_web_args',
                            nargs='?',
                            metavar='\'<arg>\'',
                            help='Arguments for sqlite_web server inside SINGLE quotes. '
                                 'ex: ... server \'-H\' \'0.0.0.0\'')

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
    # else just execute the single command
    _execute(db, args)


if __name__ == '__main__':
    main()
