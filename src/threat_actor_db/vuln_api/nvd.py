import os
import time
from dataclasses import dataclass
from datetime import datetime
from typing import List, Tuple

import requests

from db.threat_actor_database import ThreatActorDatabase
from logger import logger

"""
file: nvd.py
Description: Pull CVE data from NVD
Documentation: https://nvd.nist.gov/developers/vulnerabilities

@author Derek Garcia
"""
# prevent rate limiting
PUBLIC_RATE_LIMIT_SLEEP_SECONDS = 6
API_RATE_LIMIT_SLEEP_SECONDS = 0.6
NVD_CVE_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@dataclass
class Result:
    last_queried: datetime
    source: str
    description: str
    cwes: List[str]

    def __post_init__(self):
        self.description = self.description.strip()


class Client:
    def __init__(self):
        """
        Create a new NVD Client

        'NVD_API_KEY' env variable is used if available
        """
        # determine sleep if key is available
        self._api_key_available = True if os.getenv('NVD_API_KEY') else False
        self._sleep = API_RATE_LIMIT_SLEEP_SECONDS if self._api_key_available else PUBLIC_RATE_LIMIT_SLEEP_SECONDS
        if self._api_key_available:
            logger.debug_msg("Using NVD API Key")

    def get_query_time_estimate(self, num_requests: int) -> Tuple[int, int, int]:
        """
        Get the estimated time to query NVD

        :param num_requests: Number of requests to make
        :return: Tuple of hour, minute, second
        """
        # no queries mean a time of 0
        if num_requests == 0:
            return 0, 0, 0
        # Get estimated time
        total_time = num_requests * self._sleep
        m, s = divmod(total_time, 60)
        h, m = divmod(m, 60)
        return int(h), int(m), int(s)

    def fetch_cve(self, cve_id: str) -> Result | None:
        """
        Get CVE data from NVD

        :param cve_id: CVE to get cwes for
        :raises HTTPError: If the request fails
        :return: NVD Result of cwes and the source, None if failed to get data
        """

        nvd_url = f"{NVD_CVE_ENDPOINT}?cveId={cve_id}"
        # Sleep and request
        logger.debug_msg(f"{cve_id} | Querying {nvd_url}")
        time.sleep(self._sleep)
        # use key if available
        if self._api_key_available:
            r = requests.get(nvd_url, headers={"apiKey": os.environ["NVD_API_KEY"]})
        else:
            r = requests.get(nvd_url)
        r.raise_for_status()  # check if ok
        logger.debug_msg(f"{cve_id} | Queried {nvd_url}")
        cve = r.json()['vulnerabilities'][0]['cve']
        # todo cpes?
        description = [dsc['value'] for dsc in cve['descriptions'] if dsc['lang'] == 'en'][0]
        cwe_ids = [cwe['description'][0]['value'] for cwe in cve['weaknesses'] if
                   cwe['description'][0]['value'].startswith('CWE')]
        return Result(datetime.now(), nvd_url, description, list(cwe_ids))


def update_database(database: ThreatActorDatabase, force_update: bool = False) -> None:
    """
    Update the database with CVE data

    :param database: The database to update
    :param force_update: Overwrite existing data (Default: False)
    """
    nvd_client = Client()
    logger.info(f"Querying NVD")
    # get cves
    cve_ids_to_update = database.get_all_cves_ids(force_update)
    h, m, s = nvd_client.get_query_time_estimate(len(cve_ids_to_update))
    logger.info(f"Estimated NVD query time: {h:02d}:{m:02d}:{s:02d}")

    # get and save data
    for cve_id in logger.get_data_queue(cve_ids_to_update, "Querying NVD", "CVE"):
        cve_data = nvd_client.fetch_cve(cve_id)
        database.insert_cve(cve_id, cve_data.description, cve_data.last_queried, cve_data.source, cve_data.cwes)
