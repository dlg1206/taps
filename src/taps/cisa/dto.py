"""
File: dto.py

Description: DTO objects for working with CISA data

@author Derek Garcia
"""
from dataclasses import dataclass
from datetime import datetime
from enum import Enum

CYBERSECURITY_ADVISORY_FILTER = {"f[0]": "advisory_type:94"}
CYBERSECURITY_ANALYSIS_FILTER = {"f[0]": "advisory_type:65"}


class ReportType(Enum):
    ADVISORY = CYBERSECURITY_ADVISORY_FILTER
    ANALYSIS = CYBERSECURITY_ANALYSIS_FILTER

    @classmethod
    def create(cls, report_name: str) -> "ReportType":
        """
        Create a new report type from string

        :param report_name: Name of report type to create
        :raises ValueError: If name is unrecognized
        :return: ReportType enum
        """
        match report_name.upper():
            case 'ADVISORY':
                return ReportType.ADVISORY
            case 'ANALYSIS':
                return ReportType.ANALYSIS
            case _:
                raise ValueError(f"'{report_name}' is unrecognized report type")


class CSAFType(Enum):
    VEX = 'vex'
    ICSA = 'icsa'
    ICSMA = 'icsma'

    @classmethod
    def create(cls, file_name: str) -> "CSAFType":
        """
        Create a new CSAF type from string

        :param file_name: Name of report type to create
        :raises ValueError: If name is unrecognized
        :return: CSAFType enum
        """
        prefix = file_name.split('-')[0]
        if prefix == 'va':
            return CSAFType.VEX
        return CSAFType(prefix.lower())


@dataclass
class CSAF:
    type: CSAFType
    id: str
    title: str
    initial_release_date: datetime
    current_release_date: datetime
    summary: str


@dataclass
class CISAReport:
    type: ReportType
    id: str
    last_updated: datetime
    stix_json_url: str | None  # stix optional
    content: str
