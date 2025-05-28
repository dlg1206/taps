"""
File: csaf.py
Description: Parse CISA CSAFs for vulnerability data

@author Derek Garcia
"""
import json
import os
import re
import subprocess
from concurrent.futures.thread import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Tuple

from dateutil import parser

from db.threat_actor_database import ThreatActorDatabase
from logger import logger

RAW_CISA_CSAF_GITHUB = "https://raw.githubusercontent.com/cisagov/CSAF"

CSAF_FILE_RE = re.compile('(?:va|icsa|icsma).*json$')

MAX_THREADS = os.cpu_count()


@dataclass
class CSAF:
    csaf_id: str
    title: str
    initial_release_date: datetime
    current_release_date: datetime
    summary: str
    referenced_cves: List[str]


def _parse_csaf(csaf_file_path: str) -> Tuple[str, CSAF]:
    """
    Parse a CSAF into key items

    :param csaf_file_path: Path to CSAF to parse
    :return: file path to CSAF, DTO with CSAF entries of interest
    """
    logger.debug_msg(f"Parsing {csaf_file_path.split(os.sep)[-1]}")
    # load json
    with open(csaf_file_path, 'r', encoding='utf-8') as f:
        data = json.load(f)

    doc = data.get('document', {})
    tracking = doc.get('tracking', {})
    # combine all summaries into single string
    # todo - add more detailed note tracking?
    summary = '\n'.join([n['text'] for n in doc.get('notes', []) if n['category'] == 'summary']).strip()
    referenced_cves = [v['cve'] for v in data.get('vulnerabilities', [])]
    logger.debug_msg(f"Parsed {csaf_file_path.split(os.sep)[-1]}")
    # todo - add link to csaf report cisa website
    return csaf_file_path, CSAF(
        tracking.get('id'),
        doc.get('title'),
        parser.isoparse(tracking.get('initial_release_date')),
        parser.isoparse(tracking.get('current_release_date')),
        summary,
        referenced_cves
    )


def load_cisa_csaf_repo(database: ThreatActorDatabase,
                        repo_root_path: str,
                        update_repo: bool = False,
                        force: bool = False) -> None:
    """
    Load the CISA CSAF repo into the database

    :param database: Database to save CSAF results to
    :param repo_root_path: Path to cloned CISA CSAF repo
    :param update_repo: Check CISA CSAF repo for updates - todo
    :param force: Force update - todo
    """
    commit_hash = subprocess.check_output(
        ['git', f'--git-dir={repo_root_path}/.git', 'rev-parse', '--short', 'HEAD']).decode().strip()
    # index directory
    csaf_files = [str(p) for p in Path(repo_root_path).rglob("*") if p.is_file() and CSAF_FILE_RE.match(p.name)]
    logger.debug_msg(f"Found {len(csaf_files)} CSAFs to parse")
    cves_of_interest = set(database.get_all_cves_ids())
    # parse all the CSAFs
    valid_csaf_count = 0
    with ThreadPoolExecutor(max_workers=MAX_THREADS) as exe:
        futures = [exe.submit(_parse_csaf, path) for path in csaf_files]
        for future in logger.get_data_queue(futures, "Parsing CSAFs", "CSAF", is_threaded=True):
            file_path, csaf = future.result()
            # no CVEs of interest, don't save
            if not set(csaf.referenced_cves) & cves_of_interest:
                logger.warn(f"'{csaf.csaf_id}' has no relevant CVEs, skipping. . .")
                continue
            # else at least 1 cve of interest, save
            valid_csaf_count += 1
            rel_path = file_path.replace(os.sep, '/').removeprefix(repo_root_path)
            database.insert_csaf(
                csaf.csaf_id,
                csaf.title,
                csaf.initial_release_date,
                csaf.current_release_date,
                csaf.summary,
                commit_hash,
                datetime.now(timezone.utc),
                f"{RAW_CISA_CSAF_GITHUB}/{commit_hash}/{rel_path}",
                csaf.referenced_cves
            )
            logger.debug_msg(f"Saved '{csaf.csaf_id}'")
    logger.info(f"Parsed {len(csaf_files)} CSAFs and found {valid_csaf_count} related CSAFs")
