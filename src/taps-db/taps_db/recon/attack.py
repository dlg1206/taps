"""
File: attack.py

Description: Collect data from MITRE ATT&CK database

@author Derek Garcia
"""
import asyncio
from datetime import datetime, timezone
from enum import Enum

import requests
from aiohttp import ClientSession
from bs4 import BeautifulSoup
from taps_shared.logger import logger

from taps_db.db.threat_actor_database import ThreatActorDatabase
from taps_db.recon.dto import ThreatActor, ThreatSource, Tool
from taps_db.util.filter import CountryFilter

MITRE_ATTACK_GROUP_ROOT_URL = "https://attack.mitre.org/groups"
MITRE_ATTACK_TOOL_ROOT_URL = "https://attack.mitre.org/software"

THREAT_TABLE_CLASS = "table table-bordered table-alternate mt-2"
THREAT_ALIASES_ID = "aliasDescription"
THREAT_SOFTWARE_ID = "software"


class ThreatType(Enum):
    """Enumeration of MITRE ATT&CK threat types."""
    ACTOR = MITRE_ATTACK_GROUP_ROOT_URL
    TOOL = MITRE_ATTACK_TOOL_ROOT_URL

    @classmethod
    def create(cls, threat_name: str) -> "ThreatType":
        """
        Create a new threat type from string

        :param threat_name: Name of threat type to create
        :raises ValueError: If name is unrecognized
        :return: ThreatType enum
        """
        match threat_name.upper():
            case 'ACTOR':
                return ThreatType.ACTOR
            case 'TOOL':
                return ThreatType.TOOL
            case _:
                raise ValueError(f"'{threat_name}' is unrecognized threat type")


# pylint: disable=duplicate-code
class AttackThreatActorLoader:
    """Handles loading MITRE ATT&CK threat actor data into the database."""
    def __init__(self, database: ThreatActorDatabase, threat_type: ThreatType) -> None:
        """
        Create a new loader

        :param database: Database to save threat details to
        :param threat_type: Type of threat (actor or software)
        """
        self._database = database
        self._threat_type = threat_type
        self._threat_root_url = threat_type.value
        self._country_filter = CountryFilter()

    async def _save_actor_software_task(
        self, session: ClientSession, threat_actor: ThreatActor
    ) -> None:
        """
        Fetch and save the related software to the threat actor

        :param session: Session to use to fetch data
        :param threat_actor: DTO with threat actor data
        """
        async with session.get(f"{self._threat_root_url}/{threat_actor.id}/") as response:
            logger.debug_msg(f"Fetching '{threat_actor.id}' | {response.url}")
            response.raise_for_status()
            text = await response.text()
        logger.debug_msg(f"Fetched '{threat_actor.id}' | {response.url}")
        html_parser = BeautifulSoup(text, 'lxml')
        # attempt to find related software
        software_header = html_parser.find(id=THREAT_SOFTWARE_ID)
        software_table = software_header.find_next("table") if software_header else None
        if not software_table:
            return
        # get names of tools
        tool_names = []
        for row in software_table.find('tbody').find_all('tr'):
            tool_names.append(row.find_all(["td"])[1].get_text(strip=True))

        country_names = self._country_filter.find_keywords(threat_actor.description)
        # insert into db
        self._database.insert_threat_group(ThreatSource.ATTACK,
                                           threat_actor,
                                           datetime.now(timezone.utc),
                                           f"{self._threat_root_url}/{threat_actor.id}",
                                           country_names,
                                           tool_names)

        logger.debug_msg(f"Saved '{threat_actor.name}'")

    async def _save_groups(self, session: ClientSession) -> None:
        """
        Fetch and save the details about the provided group ID

        :param session: The session to use to get the data
        """
        async with session.get(f"{self._threat_root_url}/") as response:
            logger.debug_msg(f"Fetching {response.url}")
            response.raise_for_status()
            text = await response.text()
        logger.debug_msg(f"Fetched {response.url}")
        html_parser = BeautifulSoup(text, 'lxml')
        # parse page details
        threat_table = html_parser.find(class_=THREAT_TABLE_CLASS).find('tbody')
        dtos = []
        for row in threat_table.find_all('tr'):
            cells = row.find_all(["td"])
            group_id = cells[0].get_text(strip=True)
            name = cells[1].get_text(strip=True)
            groups_text = cells[2].get_text(strip=True).split(',')
            associated_groups = [g.strip() for g in groups_text if g.strip()]
            description = " ".join(p.get_text() for p in cells[3].find_all("p"))

            logger.info(f"Parsed '{name}'")
            if self._threat_type == ThreatType.ACTOR:
                dtos.append(ThreatActor(group_id,
                                        name,
                                        associated_groups if associated_groups else None,
                                        description))
            else:
                data = Tool(group_id,
                            name,
                            associated_groups if associated_groups else None,
                            description)
                self._database.insert_threat_group(ThreatSource.ATTACK,
                                                   data,
                                                   datetime.now(timezone.utc),
                                                   f"{self._threat_root_url}/{data.id}",
                                                   self._country_filter.find_keywords(description))

        # if fetching tools, done
        if self._threat_type == ThreatType.TOOL:
            return
        # else get actor - tool relationships
        futures = [self._save_actor_software_task(session, dto) for dto in dtos]
        reports_saved = 0
        errors = 0
        data_queue = logger.get_data_queue(
            futures, "Fetching Threat Actor tooling details", "Actor", is_async=True
        )
        for future in data_queue:
            try:
                await future
                reports_saved += 1
            except (requests.RequestException, ValueError, RuntimeError) as e:
                logger.error_exp(e)
                errors += 1

        logger.info(
            f"Parsed and saved {reports_saved} {self._threat_type.name} "
            f"Reports with {errors} errors"
        )

    async def load(self) -> None:
        """
        Parse and save Threat actor or tools from MITRE ATT&CK database
        """
        async with ClientSession() as session:
            await self._save_groups(session)


def load_attack_details(database: ThreatActorDatabase, threat_type: ThreatType) -> None:
    """
    Launch the async loader

    :param database: Database to save threat details to
    :param threat_type: Type of threat (actor or software)
    """
    asyncio.run(AttackThreatActorLoader(database, threat_type).load())
