import os
import time
from dataclasses import dataclass
from datetime import datetime
from typing import List

import requests
from requests import HTTPError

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


class CVENotFoundError(IOError):
    def __init__(self, cve_id: str, nvd_url: str):
        """
        CVE is not found in NVD

        :param cve_id: Missing CVE
        :param nvd_url: URL attempt to access for CVE
        """
        self.cve_id = cve_id
        self.nvd_url = nvd_url
        super().__init__(f"CVE '{cve_id}' does not exist: {nvd_url}")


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

    def fetch_cve(self, cve_id: str) -> Result | None:
        """
        Get CVE data from NVD

        :param cve_id: CVE to get cwes for
        :raises HTTPError: If the request fails
        :raises CVENotFoundError: If request success, but returns no CVE matches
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
        # ensure CVE exists
        if not r.json()['vulnerabilities']:
            raise CVENotFoundError(cve_id, nvd_url)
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
    # get cves
    cve_ids_to_update = database.get_all_cves_ids(not force_update)  # if !forced, only get ids that need update

    # get and save data
    for cve_id in logger.get_data_queue(cve_ids_to_update, "Querying NVD", "CVE"):
        try:
            cve_data = nvd_client.fetch_cve(cve_id)
            database.insert_cve(cve_id, cve_data.description, cve_data.last_queried, cve_data.source, cve_data.cwes)
        except HTTPError as e:
            logger.error_msg(f"{e.response.status_code} | {e.response.url}", e)
        except CVENotFoundError as e:
            logger.error_exp(e)
