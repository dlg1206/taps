import csv
import os

from db.database import Neo4jDatabase
from db.entity import Node, NodeType, Relationship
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
        with open(node_source_path, mode='r', encoding='utf-8') as file:
            csv_reader = csv.reader(file)
            property_keys = next(csv_reader)
            for row in logger.get_data_queue([r for r in csv_reader], f"Importing '{node_source_path}'", "line"):
                node = Node.create(node_type, dict(zip(property_keys, row)))
                self._database.insert_node(node, True)
        logger.debug_msg(f"Loaded {node_type.value} node from '{node_source_path}'")

    def _import_relationship(self, start_node_label: str, end_node_label: str,
                             relationship_source_path: str, is_bidirectional: bool = False) -> None:
        """
        Import relationship data

        :param start_node_label: Start Node Label
        :param end_node_label: End Node Label
        :param relationship_source_path: Path to CSV to load data from
        :param is_bidirectional: Insert reverse relationship (Default: False)
        """
        start_node_type = NodeType(start_node_label)
        end_node_type = NodeType(end_node_label)
        rel_type = start_node_type.get_relations_to(end_node_type)[0]  # todo - assumes just 1
        logger.debug_msg(
            f"Loading {start_node_label}-{rel_type.value}->{end_node_label} relationship from '{relationship_source_path}'")
        # open CSV and add data
        with open(relationship_source_path, mode='r', encoding='utf-8') as file:
            csv_reader = csv.reader(file)
            line = next(csv_reader)
            start_node_id_key, end_node_id_key, rel_property_keys = line[0], line[1], line[2:]
            for row in logger.get_data_queue([r for r in csv_reader],
                                             f"Importing '{relationship_source_path}'",
                                             "line"):
                start_node = Node.create(start_node_type, {start_node_id_key: row[0]})
                end_node = Node.create(end_node_type, {end_node_id_key: row[1]})
                rel = Relationship.create(start_node_type, rel_type, end_node_type,
                                          dict(zip(rel_property_keys, row[2:])))
                self._database.insert_relationship(start_node, rel, end_node)
                # insert reverse if bidirectional
                if is_bidirectional:
                    rev_rel = Relationship.create(end_node_type, rel.inverse_rel_type, start_node_type)
                    self._database.insert_relationship(end_node, rev_rel, start_node)

        logger.debug_msg(
            f"Loaded {start_node_label}-{rel_type.value}->{end_node_label} relationship from '{relationship_source_path}'")

    def import_csv_data(self, root_dir: str) -> None:
        """
        Import data from CSV files

        :param root_dir: Root directory of CSV data
        """
        logger.info("Importing CSV data. . .")
        logger.debug_msg(f"Processing {root_dir}")
        n_csvs = 0
        for root_dir, dirs, files in os.walk(root_dir):
            for file in files:
                # skip non csvs
                if not (file.endswith('.csv')):
                    continue
                try:
                    labels = tuple(file.removesuffix('.csv').split(RELATIONSHIP_DELIMITER))
                    # if only 1 value, is node csv
                    if len(labels) == 1:
                        self._import_node_data(labels[0], os.path.join(root_dir, file))
                    # else relationship
                    else:
                        self._import_relationship(labels[0], labels[1], os.path.join(root_dir, file),
                                                  len(labels) == 3 and labels[2] == "b")
                    n_csvs += 1
                except ValueError:
                    logger.error_msg(f"'{file}' is an unrecognized, skipping", exception=ValueError())
        logger.info(f"Imported data from {n_csvs} CSV files")
