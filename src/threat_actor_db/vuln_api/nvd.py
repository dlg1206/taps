import os
import time
from dataclasses import dataclass
from datetime import datetime
from typing import List, Tuple

import requests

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
        """
        # determine sleep if key is available
        self._sleep = PUBLIC_RATE_LIMIT_SLEEP_SECONDS if not os.getenv('NVD_API_KEY') else API_RATE_LIMIT_SLEEP_SECONDS

    def get_query_time_estimate(self, num_requests: int) -> Tuple[float, float, float]:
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
        return h, m, s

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
        r = requests.get(nvd_url)
        r.raise_for_status()  # check if ok
        logger.debug_msg(f"{cve_id} | Queried {nvd_url}")
        cve = r.json()['vulnerabilities'][0]['cve']
        # todo cpes?
        description = [dsc['value'] for dsc in cve['descriptions'] if dsc['lang'] == 'en'][0]
        cwe_ids = [cwe['description'][0]['value'] for cwe in cve['weaknesses'] if
                   cwe['description'][0]['value'].startswith('CWE')]
        return Result(datetime.now(), nvd_url, description, list(cwe_ids))
