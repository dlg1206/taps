from db.database import Node

"""
File: structure.py
Description: Structure enums for database

@author Derek Garcia
"""


class Data(Node):
    """
    Nodes for data collected
    """
    CAMPAIGN = "campaign"
    COUNTRY = "country"
    ACTOR = "actor"
    TOOL = "tool"
    CVE = "cve"
    CWE = "cwe"
