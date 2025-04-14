import csv
import os

from db.database import Neo4jDatabase
from db.entity import Node, NodeType
from logger import logger

"""
File: load.py
Description: Import data from a csv file to the database

Requirements for Importing Node CSV
- Filename: <node-label>.csv (Case Sensitive!)
- First row must indicate properties
    - node_prop_1, ..., node_prop_n

Requirements for Importing Relationship CSV
- Filename: <node-label-a>__<node-label-b>.csv (Case Sensitive!)
    - append '__b' if relationships are bi-directional
- First row must indicate ids of nodes, then properties of relationship
    - id_a, id_b, rel_prop_1, ..., rel_prop_n

@author Derek Garcia
"""

RELATIONSHIP_DELIMITER = "__"


class CSVLoader:
    def __init__(self, database: Neo4jDatabase):
        """
        Create new CSV loader to import data to the database

        :param database: Neo4j database to load data into
        """
        self._database = database

    def _import_node_data(self, node_label: str, node_source_path: str) -> None:
        """
        Import node data

        :param node_label: Label of node to import data for
        :param node_source_path: Path to CSV to load data from
        """
        node_type = NodeType(node_label)  # will err if invalid label
        logger.debug_msg(f"Loading {node_type.value} node from '{node_source_path}'")
        # open CSV and add data
        with open(node_source_path, mode='r', encoding="utf-8") as file:
            csv_reader = csv.reader(file)
            property_keys = next(csv_reader)
            for row in logger.get_data_queue([r for r in csv_reader], "Loading data", "line"):
                node = Node(node_type, dict(zip(property_keys, row)))
                self._database.insert_node(node)
        logger.debug_msg(f"Loading {node_type.value} node from '{node_source_path}'")

    def import_csv_data(self, root_dir: str) -> None:
        """
        Import data from CSV files

        :param root_dir: Root directory of CSV data
        """
        logger.debug_msg(f"Processing {root_dir}")
        for root_dir, dirs, files in os.walk(root_dir):
            for file in files:
                # skip non csvs
                if not (file.endswith('.csv')):
                    continue
                # try:
                labels = tuple(file.removesuffix('.csv').split(RELATIONSHIP_DELIMITER))
                # if only 1 value, is node csv
                if len(labels) == 1:
                    self._import_node_data(labels[0], os.path.join(root_dir, file))
                # else relationship
                else:
                    pass
                    # self._import_relationship(start_node_label, end_node_label, file)
                #
                # except ValueError:
                #     logger.error_msg(f"'{file}' is an unrecognized, skipping", exception=ValueError())
