"""
File: advisory.py

Description: Fetch and parse CISA advisory data

@author Derek Garcia
"""
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import List

import requests
from bs4 import BeautifulSoup

from db.threat_actor_database import ThreatActorDatabase
from logger import logger

CISA_ROOT_URL = "https://www.cisa.gov"
CISA_ADVISORIES_ROOT_URL = f"{CISA_ROOT_URL}/news-events/cybersecurity-advisories"
CISA_ANALYSIS_ROOT_URL = f"{CISA_ROOT_URL}/news-events/analysis-reports"
CYBERSECURITY_ADVISORY_FILTER = {"f[0]": "advisory_type:94"}
CYBERSECURITY_ANALYSIS_FILTER = {"f[0]": "advisory_type:65"}

PAGE_COUNT_RE = re.compile('.*?page=(\\d*)')
CVE_RE = re.compile('CVE-\\d{4}-\\d*')

MAX_THREADS = os.cpu_count()


@dataclass
class CISAReport:
    id: str
    last_updated: datetime
    stix_json_url: str | None  # stix optional
    content: str


class ReportType(Enum):
    ADVISORY = CYBERSECURITY_ADVISORY_FILTER
    ANALYSIS = CYBERSECURITY_ANALYSIS_FILTER

    @classmethod
    def create(cls, report_name: str) -> "ReportType":
        """
        Create a new report type from string

        :param report_name: Name of report type to create
        :raises ValueError: If name is unrecognized
        :return: ReportType enum
        """
        match report_name.upper():
            case 'ADVISORY':
                return ReportType.ADVISORY
            case 'ANALYSIS':
                return ReportType.ANALYSIS
            case _:
                raise ValueError(f"'{report_name}' is unrecognized report type")


class ReportLoader:
    def __init__(self, database: ThreatActorDatabase, report_type: ReportType) -> None:
        """
        Create a new loader

        :param database: Database to save report details to
        :param report_type: Report type of this loader
        """
        self._database = database
        self._report_type = report_type
        self._report_root_url = CISA_ADVISORIES_ROOT_URL if report_type == ReportType.ADVISORY \
            else CISA_ANALYSIS_ROOT_URL

    def _save_report_task(self, report_id: str) -> None:
        """
        Fetch and save the details about the provided advisory ID

        :param report_id: ID of report to get details for
        """
        url = f"{self._report_root_url}/{report_id}"
        logger.debug_msg(f"Fetching '{report_id}' | {url}")
        time.sleep(.5)  # sleep to prevent rate limits
        response = requests.get(url)
        response.raise_for_status()
        logger.debug_msg(f"Fetched '{report_id}' | {url}")
        html_parser = BeautifulSoup(response.text, 'lxml')
        # parse page details
        page_title_fields = html_parser.find(class_='c-page-title__fields')
        # only care about the first one with timestamp
        last_revised = page_title_fields.find(class_='c-field__content').find('time').attrs.get('datetime')
        # only care about the bulk data in the first one
        # TODO - parse this content better, currently just load raw text
        content = html_parser.find(class_='l-page-section__content').get_text(separator="\n", strip=True)
        # search for stix (assume no stix available)
        stix_url = None
        for download_div in html_parser.find_all('div', class_='c-file__download'):
            a_tag = download_div.find('a')
            if a_tag and 'href' in a_tag.attrs and a_tag['href'].endswith('.stix_.json'):
                stix_url = f"{CISA_ROOT_URL}{a_tag['href']}"
                break  # found one, break early

        report_data = CISAReport(report_id.upper(), datetime.fromisoformat(last_revised[:-1]), stix_url, content)

        cve_ids = list({match.upper() for match in CVE_RE.findall(report_data.content)})  # todo - add separate step?
        # insert into db
        self._database.insert_report(self._report_type.name,
                                     report_data.id,
                                     report_data.last_updated,
                                     report_data.stix_json_url,
                                     report_data.content,
                                     datetime.now(timezone.utc),
                                     f"{self._report_root_url}/{report_data.id}",
                                     cve_ids)
        logger.debug_msg(f"Saved '{report_data.id}'")

    def load(self, report_ids: List[str]) -> None:
        """
        Parse and save CISA reports into the database

        :param report_ids: List of CSAF paths relative to the root to parse
        """
        # parse all the reports
        reports_saved = 0
        errors = 0
        with ThreadPoolExecutor(max_workers=MAX_THREADS) as exe:
            # fetch all advisory details from the page
            futures = [exe.submit(self._save_report_task, aid) for aid in report_ids]
            for future in logger.get_data_queue(futures, "Fetching CISA Report Details", "Report", is_threaded=True):
                try:
                    future.result()
                    reports_saved += 1
                except Exception as e:
                    logger.error_exp(e)
                    errors += 1

        logger.info(f"Parsed and saved {reports_saved} {self._report_type.name} Reports with {errors} errors")


def _fetch_page_count(report_type: ReportType) -> int:
    """
    Fetch the page count

    :param report_type: Report type to filter for
    :return: the page count of advisories
    """
    response = requests.get(CISA_ADVISORIES_ROOT_URL, params=report_type.value)
    logger.debug_msg(f"Fetching page count | {response.url}")
    response.raise_for_status()

    html_parser = BeautifulSoup(response.text, 'lxml')

    # get last page eliminate
    last_page_element = html_parser.find(title="Go to last page")
    # todo - some error checking
    last_page_href = last_page_element.get('href')
    page_count = int(PAGE_COUNT_RE.match(last_page_href)[1])
    logger.debug_msg(f"Found {page_count} pages | {response.url}")
    return page_count


def _fetch_ids_from_page(report_type: ReportType, page: int) -> List[str]:
    """
    Fetch all the advisory ids from the given page

    :param report_type: Report type to filter for
    :param page: The page number to get the advisories from
    """
    response = requests.get(CISA_ADVISORIES_ROOT_URL, params={**report_type.value, 'page': page})
    logger.debug_msg(f"Fetching {response.url}")
    response.raise_for_status()

    html_parser = BeautifulSoup(response.text, 'lxml')
    advisory_teasers = html_parser.find_all(class_='c-teaser__title')
    advisory_urls = []
    # get all links to advisories
    for teaser in advisory_teasers:
        a_tag = teaser.find('a')
        if a_tag and 'href' in a_tag.attrs:
            advisory_urls.append(a_tag.get('href').split('/')[-1])
    logger.debug_msg(f"Found {len(advisory_urls)} advisories | {response.url}")
    return advisory_urls


def _fetch_all_report_ids(report_type: ReportType) -> List[str]:
    """
    Fetch all the advisory IDs available from CISA

    :param report_type: Report type to filter for
    :return: list of report IDs
    """
    page_count = _fetch_page_count(report_type)
    all_advisory_ids = set()
    # fetch all the ids from each page
    with ThreadPoolExecutor(max_workers=MAX_THREADS) as exe:
        futures = [exe.submit(_fetch_ids_from_page, report_type, page) for page in range(page_count + 1)]
        for future in logger.get_data_queue(futures, "Fetching CISA Advisory IDs", "Page", is_threaded=True):
            advisory_ids = future.result()
            all_advisory_ids.update(advisory_ids)
    # return total
    return list(all_advisory_ids)


def load_cisa_reports(database: ThreatActorDatabase, report_type: ReportType, force: bool = False) -> None:
    """
    Load the CISA report data into the database

    :param database: Database to save Advisory results to
    :param report_type: Type of report to save to the database
    :param force: Force update
    """
    report_ids = _fetch_all_report_ids(report_type)
    if not force:
        incoming_ids = {rid.upper() for rid in report_ids}
        seen_ids = set(database.get_all_cisa_report_ids(report_type.name))
        filtered_ids = incoming_ids - seen_ids
        logger.debug_msg(f"Found {len(incoming_ids) - len(filtered_ids)} reports to skip")
        # update ids
        report_ids = list(filtered_ids)

    # parse and save
    ReportLoader(database, report_type).load(report_ids)
