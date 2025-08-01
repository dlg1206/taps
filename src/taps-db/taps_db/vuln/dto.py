"""
File: dto.py

Description: DTO objects for working with CVE / CWE data

@author Derek Garcia
"""
from dataclasses import dataclass
from datetime import datetime
from typing import List


#
# NVD
#
@dataclass
class CVE:
    """
    Data from NVD
    """
    id: str
    cvss: float
    publish_date: datetime
    description: str
    source: str
    cwes: List[str]

    def __post_init__(self):
        """
        Ensure description has no newlines or leading or trailing whitespace
        """
        self.description = self.description.strip()


#
# CWEs
#

@dataclass(frozen=True)
class Consequence:
    """Data transfer object for vulnerability consequences."""
    scopes: List[str]
    impacts: List[str]

    def __hash__(self):
        """
        Hash contents to ensure identical
        """
        return hash((
            tuple(sorted(self.scopes)),
            tuple(sorted(self.impacts)),
        ))


@dataclass(frozen=True)
class RelatedWeakness:
    """Data transfer object for related weakness information."""
    cwe_id: str
    nature: str
    view_id: int
    ordinal: str


@dataclass(frozen=True)
class CWE:
    """
    Data from MITRE
    """
    id: str
    name: str
    description: str
    """
    Abstraction
    https://cwe.mitre.org/documents/cwe_usage/common_terms_cheatsheet.html
    Pillar Weakness:    These are the highest-level weaknesses that 
                        cannot be made any more abstract.

    Class Weakness:     These are weaknesses that can be described abstractly, 
                        typically independent of any specific language or technology.

    Base Weakness:      These weaknesses build on a Class weakness by 
                        providing lower-abstraction concepts for two to three 
                        dimensions, although these concepts are still typically 
                        associated with groups of specific languages, technologies, 
                        or resources.

    Variant Weakness:   These weaknesses build on a Base weakness by 
                        linking to an individual type of language, technology, 
                        or resource. They typically cover three or more dimensions.

    Compound:           A weakness that results from two or more individual weaknesses
                        being present together.
    """
    abstraction: str
    """
    Structure
    https://cwe.mitre.org/data/reports/chains_and_composites.html

    composite:  Combination of two or more separate weaknesses that can create a vulnerability, 
                but only if they all occur all the same time

    chain:      A sequence of two or more separate weaknesses that can be 
                closely linked together within software, CWE refers to X as 
                "primary" to Y, and Y is "resultant" from X

    simple:     Self contained, not dependent on anything else
    """
    structure: str
    modes_of_introduction: List[str]
    likelihood_of_exploit: str
    common_consequences: List[Consequence]
    related_weaknesses: List[RelatedWeakness]
