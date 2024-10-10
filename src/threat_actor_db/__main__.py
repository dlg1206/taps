"""
File: __main.py__
Description: Main Program that loads env vars and launches database

@author Derek Garcia
"""
import argparse
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

from db.Database import Database


def main() -> None:
    """
    Init quote database and launch bot
    """
    database = Database(os.getenv("DATABASE_PATH"))


if __name__ == '__main__':
    """
    Load env variables for db to use
    """

    parser = argparse.ArgumentParser()
    parser.add_argument('-e', '--environment',
                        help="Environment file with database connection details"
                        )
    args = parser.parse_args()

    if args.environment is None:
        load_dotenv()
    else:
        load_dotenv(dotenv_path=Path(args.environment))

    main()
