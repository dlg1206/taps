import json
import time
from datetime import timedelta, datetime
from typing import List, Tuple
from urllib.error import HTTPError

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


class NVDResult:
    def __init__(self, source: str, cwe_ids: List[str]):
        self.source = source
        self.cwe_ids = cwe_ids


def _nvd_sleep(last_request_time):
    """
    Dynamically calculate sleep time based on last request

    :param last_request_time: datetime of the last time NVD was queried
    :return: none
    """

    # Don't sleep if greater than 6 seconds
    if datetime.now() > (last_request_time + timedelta(seconds=NVD_SLEEP)):
        return

    # Calculate remaining sleep time
    sleep_remaining = timedelta(seconds=NVD_SLEEP) - (datetime.now() - last_request_time)
    time.sleep(sleep_remaining.total_seconds())


def _search_by_cve_id(last_request_time, cve_id: str) -> json:
    """
    Query NVD using the CVE endpoint

    :param last_request_time: datetime of the last time NVD was queried
    :param cve_id: ID of cve
    :return: NVD response object
    """
    # Build url and report
    url = f"{NVD_CVE_ENDPOINT}?cveId={cve_id}"
    logger.debug_msg(f"{cve_id} | Endpoint: {url}")

    # Sleep and request
    _nvd_sleep(last_request_time)
    r = requests.get(url)
    r.raise_for_status()    # check if ok
    return r.json()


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


def get_cwe_ids(cve_id: str) -> NVDResult | None:
    """
    Get CWEs for the CVE from NVD

    :param cve_id: CVE to get cwes for
    :return: NVD Result of cwes and the source, None if failed to get data
    """
    try:
        source = f"{NVD_CVE_ENDPOINT}?cveId={cve_id}"
        cve = _search_by_cve_id(datetime.now(), cve_id)['vulnerabilities'][0]['cve']
        cwe_ids = {cwe['description'][0]['value'] for cwe in cve['weaknesses']}
        return NVDResult(source, list(cwe_ids))
    except Exception as e:
        logger.error_exp(e)
