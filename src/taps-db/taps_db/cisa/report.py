"""
File: advisory.py

Description: Fetch and parse CISA advisory data

@author Derek Garcia
"""
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import List

import requests
from bs4 import BeautifulSoup
from taps_shared.logger import logger

from taps_db.cisa.dto import CISAReport, ReportType
from taps_db.db.threat_actor_database import ThreatActorDatabase
from taps_db.util.filter import find_cves, CountryFilter, Filter

CISA_ROOT_URL = "https://www.cisa.gov"
CISA_ADVISORIES_ROOT_URL = f"{CISA_ROOT_URL}/news-events/cybersecurity-advisories"
CISA_ANALYSIS_ROOT_URL = f"{CISA_ROOT_URL}/news-events/analysis-reports"

PAGE_COUNT_RE = re.compile('.*?page=(\\d*)')

MAX_THREADS = os.cpu_count()


def extract_clean_content(section_root) -> str:
    """
    Extract cleaned text body from a CISA article section.
    
    Filters out:
    - Tables and figures
    - Contact information blocks
    - Standard disclaimers
    - Boilerplate sections
    
    :param section_root: BeautifulSoup element containing article content
    :return: Cleaned article text
    """
    if section_root is None:
        return ""

    cleaned_lines: List[str] = []

    # Tags that *usually* contain textual information we care about
    valid_text_tags = {"p", "h2", "h3", "h4", "h5", "h6", "ul", "ol"}

    # Skip entire sub-trees for these tags - they represent non-textual or noisy data
    skip_tags = {"table", "figure", "pre", "code"}

    # Common phrases that identify boiler-plate sections we want to drop
    banned_prefixes = (
        "contact",          # Contact information blocks
        "for more information",  # Generic closing statements
        "this product is provided",  # Standard CISA disclaimer
        "authors",
        "media inquiries",
        "purpose",
    )

    for child in section_root.descendants:
        if child.name is None:
            # Plain NavigableString
            continue

        if child.name in skip_tags:
            # Skip entire subtree
            continue

        if child.name in valid_text_tags:
            raw_text = child.get_text(" ", strip=True)
            if not raw_text:
                continue

            # Filter out banned prefixes (case-insensitive)
            lowered = raw_text.lower()
            if any(lowered.startswith(prefix) for prefix in banned_prefixes):
                continue

            cleaned_lines.append(raw_text)

    return "\n".join(cleaned_lines)


class ReportLoader:
    """Handles loading CISA security reports into the database."""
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
        self._country_filter = CountryFilter()
        self._tool_filter = Filter(set(database.get_all_tool_names()))
        self._actor_filter = Filter(set(database.get_all_threat_actor_names()))

    def _save_report_task(self, report_id: str) -> None:
        """
        Fetch and save the details about the provided advisory ID

        :param report_id: ID of report to get details for
        """
        url = f"{self._report_root_url}/{report_id}"
        logger.debug_msg(f"Fetching '{report_id}' | {url}")
        time.sleep(.5)  # sleep to prevent rate limits
        response = requests.get(url, timeout=30)
        response.raise_for_status()
        logger.debug_msg(f"Fetched '{report_id}' | {url}")
        html_parser = BeautifulSoup(response.text, 'lxml')
        # parse page details
        page_title_fields = html_parser.find(class_='c-page-title__fields')
        # only care about the first one with timestamp
        field_content = page_title_fields.find(class_='c-field__content')
        last_revised = field_content.find('time').attrs.get('datetime')
        # Extract the main body of the article while ignoring unwanted sections such as
        # contact information, tables, figures, and common disclaimers.
        # The layout of CISA pages is fairly consistent - the bulk of the report lives
        # inside a <div class="l-page-section__content"> element.  Children inside
        # this container include headings, paragraphs, lists, tables, and figures.

        section = html_parser.find(class_='l-page-section__content')
        content = extract_clean_content(section)
        # search for stix (assume no stix available)
        stix_url = None
        for download_div in html_parser.find_all('div', class_='c-file__download'):
            a_tag = download_div.find('a')
            if a_tag and 'href' in a_tag.attrs and a_tag['href'].endswith('.stix_.json'):
                stix_url = f"{CISA_ROOT_URL}{a_tag['href']}"
                break  # found one, break early
        # create dto
        report = CISAReport(self._report_type,
                            report_id.upper(),
                            datetime.fromisoformat(last_revised[:-1]),
                            stix_url,
                            content)
        # insert into db
        ref_cve = find_cves(report.content)
        ref_country = self._country_filter.find_keywords(report.content)
        ref_tool = self._tool_filter.find_keywords(report.content)
        ref_actor = self._actor_filter.find_keywords(report.content)
        self._database.insert_report(report,
                                     datetime.now(timezone.utc),
                                     f"{self._report_root_url}/{report.id.lower()}",
                                     ref_cve,
                                     ref_country,
                                     ref_actor,
                                     ref_tool)
        logger.debug_msg(f"Saved '{report.id}'")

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
            data_queue = logger.get_data_queue(
                futures, "Fetching CISA Report Details", "Report", is_threaded=True
            )
            for future in data_queue:
                try:
                    future.result()
                    reports_saved += 1
                except (requests.RequestException, ValueError, RuntimeError) as e:
                    logger.error_exp(e)
                    errors += 1

        logger.info(
            f"Parsed and saved {reports_saved} {self._report_type.name} "
            f"Reports with {errors} errors"
        )


def _fetch_page_count(report_type: ReportType) -> int:
    """
    Fetch the page count

    :param report_type: Report type to filter for
    :return: the page count of advisories
    """
    response = requests.get(CISA_ADVISORIES_ROOT_URL, params=report_type.value, timeout=30)
    logger.debug_msg(f"Fetching page count | {response.url}")
    response.raise_for_status()

    html_parser = BeautifulSoup(response.text, 'lxml')

    # get last page eliminate
    last_page_element = html_parser.find(title="Go to last page")
    # TODO: some error checking
    # Error checking implemented below
    if not last_page_element:
        raise RuntimeError("Could not find pagination element on CISA page")

    last_page_href = last_page_element.get('href')
    if not last_page_href:
        raise RuntimeError("Could not find pagination href on CISA page")

    match = PAGE_COUNT_RE.match(last_page_href)
    if not match:
        raise RuntimeError("Could not parse page count from CISA pagination")

    page_count = int(match[1])
    logger.debug_msg(f"Found {page_count} pages | {response.url}")
    return page_count


def _fetch_ids_from_page(report_type: ReportType, page: int) -> List[str]:
    """
    Fetch all the advisory ids from the given page

    :param report_type: Report type to filter for
    :param page: The page number to get the advisories from
    """
    response = requests.get(
        CISA_ADVISORIES_ROOT_URL,
        params={**report_type.value, 'page': page},
        timeout=30
    )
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
        page_futures = [
            exe.submit(_fetch_ids_from_page, report_type, page)
            for page in range(page_count + 1)
        ]
        id_queue = logger.get_data_queue(
            page_futures, "Fetching CISA Advisory IDs", "Page", is_threaded=True
        )
        for future in id_queue:
            advisory_ids = future.result()
            all_advisory_ids.update(advisory_ids)
    # return total
    return list(all_advisory_ids)


def load_cisa_reports(
    database: ThreatActorDatabase,
    report_type: ReportType,
    force: bool = False
) -> None:
    """
    Load the CISA report data into the database

    :param database: Database to save Advisory results to
    :param report_type: Type of report to save to the database
    :param force: Force update
    """
    report_ids = _fetch_all_report_ids(report_type)
    if not force:
        incoming_ids = {rid.upper() for rid in report_ids}
        seen_ids = set(database.get_all_cisa_report_ids(report_type))
        filtered_ids = incoming_ids - seen_ids
        logger.debug_msg(f"Found {len(incoming_ids) - len(filtered_ids)} reports to skip")
        # update ids
        report_ids = list(filtered_ids)

    # parse and save
    ReportLoader(database, report_type).load(report_ids)
