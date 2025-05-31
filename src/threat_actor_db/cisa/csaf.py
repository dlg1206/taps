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

CSAF_FILE_RE = re.compile('((?:va|icsa|icsma).*?)\\.json$')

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


def _check_for_csaf_repo_updates(repo_root_path: str, local_commit: str) -> str:
    """
    Check for CSAF repository updates and only updates if needed

    :raises CSAFRepoUpdateError: If failed to get updates
    :param repo_root_path: Path to cloned CISA CSAF repo
    :param local_commit: Commit hash of the local repo
    :return: The commit hash of the updated repo
    """
    logger.info(f"Checking for updates. . .")
    git_dir = f"{repo_root_path}/.git"
    work_tree = repo_root_path

    try:
        # check for updates via fetch
        subprocess.run(['git', f'--git-dir={git_dir}', f'--work-tree={work_tree}', 'fetch'],
                       check=True,
                       stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        # remote commit hash
        remote_commit = subprocess.run(['git', f'--git-dir={git_dir}', 'rev-parse', '--short', '@{u}'],
                                       check=True,
                                       capture_output=True,
                                       text=True).stdout.strip()
        logger.debug_msg(f"local: {local_commit} | remote: {remote_commit}")
        # if diff, update
        if local_commit != remote_commit:
            logger.info("Update available, pulling. . .")
            subprocess.run(['git', f'--git-dir={git_dir}', f'--work-tree={work_tree}', 'pull'],
                           check=True,
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)

        logger.info("CISA CSAF repo up to date")
        return remote_commit  # remote now == local
    except subprocess.CalledProcessError as e:
        # wrap any subprocess call
        raise CSAFRepoUpdateError(repo_root_path) from e


def load_cisa_csaf_repo(database: ThreatActorDatabase,
                        repo_root_path: str,
                        update_repo: bool = False,
                        update_csaf: bool = False,
                        force: bool = False) -> None:
    """
    Load the CISA CSAF repo into the database

    :param database: Database to save CSAF results to
    :param repo_root_path: Path to cloned CISA CSAF repo
    :param update_repo: Check CISA CSAF repo for updates (Default: False)
    :param update_csaf: Update if stored CSAF doesn't match local hash (Default: False)
    :param force: Force update, even if it already exists (Default: False)
    """
    # get local commit,
    commit_hash = subprocess.run(['git', f'--git-dir={repo_root_path}/.git', 'rev-parse', '--short', '@'],
                                 check=True,
                                 capture_output=True,
                                 text=True).stdout.strip()
    # update if requested
    if update_repo:
        commit_hash = _check_for_csaf_repo_updates(repo_root_path, commit_hash)

    # if not updating everything
    if not force:
        # if updating CSAFs, only skip stored CSAFs that match the local hash (we know they are identical)
        # else skip CSAFs already in the db
        csaf_ids_for_skip = set(database.get_all_csaf_ids(commit_hash) if update_csaf else database.get_all_csaf_ids())
        logger.debug_msg(f"Found {len(csaf_ids_for_skip)} CSAFs to skip")
    else:
        # else add everything
        csaf_ids_for_skip = set()

    # index directory, skipping those
    csaf_files = []
    logger.info("Queuing CSAFs for processing")
    for p in Path(repo_root_path).rglob("*"):
        if p.is_file():
            match = CSAF_FILE_RE.match(p.name)
            if match:
                if match.group(1).upper() not in csaf_ids_for_skip:
                    csaf_files.append(str(p))
                    logger.debug_msg(f"Added '{p.name}' to queue")
                else:
                    logger.debug_msg(f"Found '{p.name}', but already in the database, skipping. . .")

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
