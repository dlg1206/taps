from argparse import ArgumentParser, Namespace, RawDescriptionHelpFormatter

from dotenv import load_dotenv
from taps_shared.logger import logger, Level

from api.ollama import DEFAULT_OLLAMA_HOST, DEFAULT_OLLAMA_PORT
from api.server import DEFAULT_FLASK_HOST, DEFAULT_FLASK_PORT, TapsAPIServer
from cisa.csaf import load_cisa_csaf_repo
from cisa.report import load_cisa_reports, ReportType
from db.load import CSVLoader
from db.threat_actor_database import ThreatActorDatabase
from recon.attack import load_attack_details, ThreatType
from vuln import mitre, nvd

PROG_NAME = 'taps'

"""
File: __main.py__
Description: Main Program that loads env vars and launches database

@author Derek Garcia
"""


def _execute(database: ThreatActorDatabase, args: Namespace) -> None:
    """
    Execute a given cli command

    :param database: Threat Actor Database
    :param args: args to get command details from
    """
    match args.command:
        # Load data into db
        case 'load':
            if args.init:
                database.load_constraints()
            CSVLoader(database).import_csv_data(args.csv_directory)
        # Update CVE details with data from NVD
        case 'update':
            nvd.update_database(database, args.of_interest, args.force)
            mitre.update_database(database, args.cwe_catalog_path, args.force)
        # load the cisa csaf directory
        case 'load-csaf':
            load_cisa_csaf_repo(database, args.cisa_csaf_directory, args.update_repo, args.update, args.force)
        # Check for CISA advisories and load them into the database
        case 'load-advisory':
            load_cisa_reports(database, ReportType.create(args.report_type), args.force)
        # Check for threat actor sources
        case 'load-attack':
            load_attack_details(database, ThreatType.create(args.threat_type))
        case 'server':
            TapsAPIServer(database, args.host, args.port, args.ollama_host, args.ollama_port, args.debug).run()


def _create_parser() -> ArgumentParser:
    """
    Create the Arg parser

    :return: Arg parser
    """
    parser = ArgumentParser(
        description="TAPS: Threat Actor Profiler System",
        prog=PROG_NAME
    )

    # add the initial db arg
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

    # Update command
    update = commands.add_parser('update',
                                 help="Search NVD to update CVEs with data",
                                 description="Search NVD to update CVEs with data and add CWE data")
    update.add_argument('-c', '--cwe-catalog-path',
                        help="Path to CWE catalog to access data from",
                        required=True
                        )
    update.add_argument('--of-interest',
                        help="Only query for CVEs that have direct connection to a tool or threat actor",
                        action='store_true',
                        default=False)
    update.add_argument('-f', '--force',
                        help="Overwrite existing data from NVD if it exists",
                        action='store_true',
                        default=False)

    # Load command
    load = commands.add_parser('load',
                               help="Load CSV data to database",
                               description="""
Load CSV data into the database based on configuration schema configuration. 

This can be done automatically, but must follow a strict naming convention. 
File names are case sensitive!
---
Node Data
- Filename: <node-label>.csv
- First row must indicate properties
    - node_prop_1, ..., node_prop_n
---
Relationship Data
- Filename: <node-label-a>__<node-label-b>.csv
    - append '__b' if relationships are bi-directional
- First row must indicate ids of nodes, then properties of relationship
    - id_a, id_b, rel_prop_1, ..., rel_prop_n
                                """,
                               formatter_class=RawDescriptionHelpFormatter)

    load.add_argument('csv_directory',
                      metavar="<path>",
                      type=str,
                      help="Root directory of the csvs to load")
    load.add_argument('-i', '--init',
                      action='store_true',
                      help="First time init of database - Load constraints into database before data")

    # load_csaf command
    load_csaf = commands.add_parser('load-csaf',
                                    help="Load the CISA CSAF database into the db",
                                    description="Load the CISA CSAF database into the db")
    load_csaf.add_argument('cisa_csaf_directory',
                           metavar="<path>",
                           type=str,
                           help="Root directory of local clone of the CISA CSAF repo")

    load_csaf.add_argument('-u', '--update',
                           help="Update CSAFs in the database even if they match the CSAF repo commit",
                           action='store_true')

    load_csaf.add_argument('--update-repo',
                           help="Update CISA CSAF repo if out of date",
                           action='store_true')

    load_csaf.add_argument('-f', '--force',
                           help="Overwrite existing data",
                           action='store_true')

    # load advisory command
    load_advisory = commands.add_parser('load-advisory',
                                        help="Load the CISA advisory database into the db",
                                        description="Load the CISA advisory database into the db")
    load_advisory.add_argument('-r', '--report-type',
                               help="Determine which report type to save",
                               choices=[ReportType.ADVISORY.name.lower(), ReportType.ANALYSIS.name.lower()])
    load_advisory.add_argument('-f', '--force',
                               help="Overwrite existing data",
                               action='store_true')

    # load attack command
    load_advisory = commands.add_parser('load-attack',
                                        help="Load the MITRE ATT&CK threat actors and tools into the db",
                                        description="Load the MITRE ATT&CK threat actors and tools into the db")
    load_advisory.add_argument('-t', '--threat-type',
                               help="Determine which threat type to save",
                               choices=[ThreatType.ACTOR.name.lower(), ThreatType.TOOL.name.lower()])

    # server command
    # todo - add further ollama config
    server = commands.add_parser('server', help="Launch API server")
    server.add_argument('-H', '--host',
                        metavar="<domain>",
                        type=str,
                        help=f"Host of API server (Default: {DEFAULT_FLASK_HOST})",
                        default=DEFAULT_FLASK_HOST)

    server.add_argument('-p', '--port',
                        metavar="<port>",
                        type=int,
                        help=f"Port of API server (Default: {DEFAULT_FLASK_PORT})",
                        default=DEFAULT_FLASK_PORT)

    server.add_argument('-oH', '--ollama-host',
                        metavar="<domain>",
                        type=str,
                        help=f"Host of Ollama API server (Default: {DEFAULT_OLLAMA_HOST})",
                        default=DEFAULT_OLLAMA_HOST)

    server.add_argument('-op', '--ollama-port',
                        metavar="<port>",
                        type=int,
                        help=f"Port of Ollama API server (Default: {DEFAULT_OLLAMA_PORT})",
                        default=DEFAULT_OLLAMA_PORT)

    server.add_argument('-d', '--debug',
                        action="store_true",
                        help="Enable debug logging (Default: False)",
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

    try:
        # todo - args for where to access database
        with ThreatActorDatabase() as db:
            # Execute cli command
            _execute(db, args)
    except Exception as e:
        logger.fatal(e)


if __name__ == '__main__':
    load_dotenv()
    main()
