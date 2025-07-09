import os
import time
from datetime import datetime, timezone

import requests
from dateutil import parser
from requests import HTTPError
from taps_shared.logger import logger

from db.threat_actor_database import ThreatActorDatabase
from util.filter import CountryFilter, Filter
<<<<<<<< HEAD:taps-db/taps_db/vuln/nvd.py
========
from util.logger import logger
>>>>>>>> 37342e3 (Merge branch 'feature/ollama-infra'):taps/vuln/nvd.py
from vuln.dto import CVE

"""
file: nvd.py
Description: Pull CVE data from NVD
Documentation: https://nvd.nist.gov/developers/vulnerabilities

Adapted from https://github.com/dlg1206/graven/blob/main/graven/graven/worker/vuln_fetcher.py 

@author Derek Garcia
"""
# prevent rate limiting
PUBLIC_RATE_LIMIT_SLEEP_SECONDS = 6
API_RATE_LIMIT_SLEEP_SECONDS = 0.6
NVD_CVE_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class CVENotFoundError(IOError):
    """
    CVE is not found in NVD
    """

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
        self._api_key_available = bool(os.getenv('NVD_API_KEY'))
        self._sleep = API_RATE_LIMIT_SLEEP_SECONDS if self._api_key_available else PUBLIC_RATE_LIMIT_SLEEP_SECONDS
        if self._api_key_available:
            logger.info("Using NVD API Key")
        else:
            logger.warn("Not using NVD API Key, this will affect query time")

    def fetch_cve(self, cve_id: str) -> CVE:
        """
        Get CVE data from NVD

        :param cve_id: CVE to get cwes for
        :raises RequestException: If the request fails
        :raises CVENotFoundError: If request success, but returns no CVE matches
        :return: NVD Result of cve data
        """

        nvd_url = f"{NVD_CVE_ENDPOINT}?cveId={cve_id}"
        # ensure sleep before next attempt
        logger.debug_msg(f"{cve_id} | Sleeping for {self._sleep} seconds")
        time.sleep(self._sleep)
        # use key if available
        headers = {"apiKey": os.environ["NVD_API_KEY"]} if self._api_key_available else None
        r = requests.get(nvd_url, headers=headers, allow_redirects=True, timeout=999)
        r.raise_for_status()  # check if ok
        logger.debug_msg(f"Queried {nvd_url}")
        # ensure CVE exists
        if not r.json()['vulnerabilities']:
            raise CVENotFoundError(cve_id, nvd_url)
        cve = r.json()['vulnerabilities'][0]['cve']
        # get cvss 3.1 if available
        cvss_score = None
        cvss_31_metrics = cve.get('metrics', {}).get('cvssMetricV31')
        if cvss_31_metrics:
            cvss_score = float(cvss_31_metrics[0]['cvssData']['baseScore'])
        # get additional CVE details
        description = [dsc['value']
                       for dsc in cve['descriptions'] if dsc['lang'] == 'en'][0]
        cwe_ids = [cwe['description'][0]['value'] for cwe in cve.get('weaknesses', [])
                   if cwe['description'][0]['value'].startswith('CWE')]

        # return results
        return CVE(
            id=cve_id,
            cvss=cvss_score,
            publish_date=parser.isoparse(cve['published']),
            description=description,
            source=nvd_url,
            cwes=cwe_ids)


def update_database(database: ThreatActorDatabase, of_interest: bool = False, force_update: bool = False) -> None:
    """
    Update the database with CVE data

    :param database: The database to update
    :param of_interest: Only query for CVEs that have direct connection
    to a tool or threat actor (Default: False)
    :param force_update: Overwrite existing data (Default: False)
    """
    nvd_client = Client()
    country_filter = CountryFilter()
    tool_filter = Filter(set(database.get_all_tool_names()))
    actor_filter = Filter(set(database.get_all_threat_actor_names()))
    # get cves
    # if !forced, only get ids that need update
    cve_ids_to_update = database.get_all_cves_ids(not force_update, of_interest)

    # get and save data
    for cve_id in logger.get_data_queue(cve_ids_to_update, "Querying NVD", "CVE"):
        try:
            cve = nvd_client.fetch_cve(cve_id)
            ref_country = country_filter.find_keywords(cve.description)
            ref_tool = tool_filter.find_keywords(cve.description)
            ref_actor = actor_filter.find_keywords(cve.description)
            database.insert_cve(cve, datetime.now(timezone.utc), ref_country, ref_actor, ref_tool)
        except HTTPError as e:
            logger.error_msg(f"{e.response.status_code} | {e.response.url}", e)
        except CVENotFoundError as e:
            logger.error_exp(e)
