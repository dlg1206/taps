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


class CSAFRepoUpdateError(Exception):
    def __init__(self, repo_path: str):
        super().__init__(f"Failed to update the CISA CSAF repository at '{repo_path}'")
        self.repo_path = repo_path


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


def _check_for_csaf_repo_updates(repo_root_path: str, update: bool) -> str:
    """
    Check for CSAF repository updates and only updates if needed

    :raises CSAFRepoUpdateError: If failed to get updates
    :param repo_root_path: Path to cloned CISA CSAF repo
    :param update: Whether to update the repo or not
    :return: The commit hash of the local CSAF repo
    """
    logger.info(f"Checking for updates")
    git_dir = f"{repo_root_path}/.git"
    work_tree = repo_root_path

    try:
        # check for updates via fetch
        subprocess.run(['git', f'--git-dir={git_dir}', f'--work-tree={work_tree}', 'fetch'],
                       check=True,
                       stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        # get local and remote commit hash
        local = subprocess.run(['git', f'--git-dir={git_dir}', 'rev-parse', '--short', '@'],
                               check=True,
                               capture_output=True,
                               text=True).stdout.strip()
        remote = subprocess.run(['git', f'--git-dir={git_dir}', 'rev-parse', '--short', '@{u}'],
                                check=True,
                                capture_output=True,
                                text=True).stdout.strip()
        logger.debug_msg(f"local: {local} | remote: {remote}")
        # if diff, update
        if local != remote:
            if update:
                logger.info("Update available, pulling. . .")
                subprocess.run(['git', f'--git-dir={git_dir}', f'--work-tree={work_tree}', 'pull'],
                               check=True,
                               stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
            else:
                logger.warn("Update available but skipping. Use the '-u' flag to update")
                return local
        logger.info("CISA CSAF repo up to date")
        return local
    except subprocess.CalledProcessError as e:
        # wrap any subprocess call
        raise CSAFRepoUpdateError(repo_root_path) from e


def load_cisa_csaf_repo(database: ThreatActorDatabase,
                        repo_root_path: str,
                        update: bool = False,
                        force: bool = False) -> None:
    """
    Load the CISA CSAF repo into the database

    :param database: Database to save CSAF results to
    :param repo_root_path: Path to cloned CISA CSAF repo
    :param update: Check CISA CSAF repo for updates
    :param force: Force update - todo, else update those that don't match the hash
    """
    # get local commit, update if requested
    commit_hash = _check_for_csaf_repo_updates(repo_root_path, update)

    # index directory
    csaf_files = [str(p) for p in Path(repo_root_path).rglob("*") if p.is_file() and CSAF_FILE_RE.match(p.name)]
    logger.debug_msg(f"Found {len(csaf_files)} CSAFs to parse")

    # parse all the CSAFs
    with ThreadPoolExecutor(max_workers=MAX_THREADS) as exe:
        futures = [exe.submit(_parse_csaf, path) for path in csaf_files]
        for future in logger.get_data_queue(futures, "Parsing CSAFs", "CSAF", is_threaded=True):
            file_path, csaf = future.result()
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
    logger.info(f"Parsed and saved {len(csaf_files)} CSAFs")
