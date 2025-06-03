"""
File: dto.py

Description: DTO objects with threat actor data

@author Derek Garcia
"""
from dataclasses import dataclass
from enum import Enum
from typing import List


class ThreatSource(Enum):
    ATTACK = "attack"


@dataclass
class Tool:
    id: str
    name: str
    aliases: List[str] | None
    description: str


@dataclass
class ThreatActor:
    id: str
    name: str
    aliases: List[str] | None
    description: str
