"""
File: search.py
Description: Search MITRE CWE site for technical impacts

@author Derek Garcia
"""
import re
from typing import List

import aiohttp
from aiohttp import ClientResponseError

from log.logger import logger

MITRE_CWE_ROOT = "https://cwe.mitre.org/data/definitions"
USAGE_REGEX = re.compile("Usage: <span style=\"color.*?>(.*?)<")
DESCRIPTION_REGEX = re.compile(
    "id=\"oc_[0-9]{2,3}_Description.*?\"indent\">(?:.*?\"width:40%\">|)(.*?)(?:</td>|</div>)")
TECHNICAL_IMPACT_REGEX = re.compile("Technical Impact:</span><i>(.*?)</i>")


class MitreCWEResult:
    def __init__(self, source: str, usage: str, description: str, technical_impacts: List[str]):
        self.source = source
        self.usage = usage
        self.description = description
        self.technical_impacts = technical_impacts


async def fetch_cwe(cwe_id: str) -> MitreCWEResult | None:
    """
    Fetch technical impacts from MITRE CWE site

    :param cwe_id: CWE ID to get impacts for
    :return: Result object with usage, description, and technical impacts
    """
    try:
        number = cwe_id.split('-')[1]  # just get number
        mitre_url = f"{MITRE_CWE_ROOT}/{number}.html"
        async with aiohttp.ClientSession() as session:
            async with session.get(mitre_url) as response:
                logger.debug_msg(f"{cwe_id} | Querying {mitre_url}")
                # get HTML
                response.raise_for_status()
                html = await response.text()
                logger.debug_msg(f"{cwe_id} | Queried {mitre_url}")
    except ClientResponseError as e:
        logger.error_exp(e)
        return None
    # Extract technical impacts
    technical_impacts = []
    for hit in TECHNICAL_IMPACT_REGEX.findall(html):
        technical_impacts += [ti.strip() for ti in hit.split(";")]

    return MitreCWEResult(mitre_url, USAGE_REGEX.search(html).group(1).strip(),
                          DESCRIPTION_REGEX.search(html).group(1).strip(), technical_impacts)
