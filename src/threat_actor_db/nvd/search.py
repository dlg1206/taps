import time
from typing import List, Tuple

import requests

from log.logger import logger

"""
file: search.py
Description: pulls CVE data from NVD
Documentation: https://nvd.nist.gov/developers/vulnerabilities

@author Derek Garcia
"""
NVD_SLEEP = 6  # prevent rate limiting

NVD_CVE_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NVDCVEResult:
    def __init__(self, source: str, description: str, cwes: List[str]):
        self.source = source
        self.description = description
        self.cwes = cwes


def get_query_time_estimate(num_requests: int) -> Tuple[float, float, float]:
    """
    Get the estimated time to query NVD

    :param num_requests: Number of requests to make
    :return: Tuple of hour, minute, second
    """
    # no queries mean a time of 0
    if num_requests == 0:
        return 0, 0, 0
    # Get estimated time
    total_time = num_requests * NVD_SLEEP
    m, s = divmod(total_time, 60)
    h, m = divmod(m, 60)
    return h, m, s


def fetch_cve(cve_id: str) -> NVDCVEResult | None:
    """
    Get CWEs for the CVE from NVD

    :param cve_id: CVE to get cwes for
    :return: NVD Result of cwes and the source, None if failed to get data
    """
    try:
        nvd_url = f"{NVD_CVE_ENDPOINT}?cveId={cve_id}"
        # Sleep and request
        logger.debug_msg(f"{cve_id} | Querying {nvd_url}")
        time.sleep(NVD_SLEEP)
        r = requests.get(nvd_url)
        r.raise_for_status()  # check if ok
        logger.debug_msg(f"{cve_id} | Queried {nvd_url}")
        cve = r.json()['vulnerabilities'][0]['cve']
        # todo cpes?
        description = [dcs['value'] for dcs in cve['descriptions'] if dcs['lang'] == 'en'][0]
        cwe_ids = {cwe['description'][0]['value'] for cwe in cve['weaknesses']}
        return NVDCVEResult(nvd_url, description.strip(), list(cwe_ids))
    except Exception as e:
        logger.error_exp(e)
        return None
