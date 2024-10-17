"""
File: search.py
Description: Search MITRE CWE site for technical impacts

@author Derek Garcia
"""
import re
from typing import List

import aiohttp

from log.logger import logger

MITRE_CWE_ROOT = "https://cwe.mitre.org/data/definitions"
TECHNICAL_IMPACT_REGEX = re.compile("Technical Impact:</span><i>(.*?)</i>")


async def fetch_technical_impacts(cwe_id: str) -> List[str] | None:
    """
    Fetch technical impacts from MITRE CWE site

    :param cwe_id: CWE ID to get impacts for
    :return: List of technical impacts
    """
    number = cwe_id.split('-')[1]   # just get number
    async with aiohttp.ClientSession() as session:
        async with session.get(f"{MITRE_CWE_ROOT}/{number}.html") as response:
            logger.debug_msg(f"{cwe_id} | Endpoint: {MITRE_CWE_ROOT}/{number}.html")
            # get HTML
            try:
                response.raise_for_status()
                html = await response.text()
            except Exception as e:
                logger.error_exp(e)
                return None
    # Extract technical impacts
    technical_impacts = []
    for hit in TECHNICAL_IMPACT_REGEX.findall(html):
        technical_impacts += [ti.strip() for ti in hit.split(";")]

    return technical_impacts
