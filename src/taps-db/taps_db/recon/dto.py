"""
File: dto.py

Description: DTO objects with threat actor data

@author Derek Garcia
"""
from dataclasses import dataclass
from enum import Enum
from typing import List


class ThreatSource(Enum):
    """Enumeration of different threat intelligence sources."""
    ATTACK = "attack"


@dataclass
class Tool:
    """Data transfer object for threat actor tools and techniques."""
    id: str
    name: str
    aliases: List[str] | None
    description: str


@dataclass
class ThreatActor:
    """Data transfer object for threat actor information."""
    id: str
    name: str
    aliases: List[str] | None
    description: str
