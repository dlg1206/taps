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
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from dateutil import parser
from taps_shared.logger import logger

from taps_db.cisa.dto import CSAF, CSAFType
from taps_db.db.threat_actor_database import ThreatActorDatabase
from taps_db.util.filter import CountryFilter, Filter

RAW_CISA_CSAF_GITHUB = "https://raw.githubusercontent.com/cisagov/CSAF"

CISA_ROOT_URL = "https://www.cisa.gov"
CISA_ICSA_REPORT_ROOT_URL = f"{CISA_ROOT_URL}/news-events/ics-advisories"
CISA_ICSM_REPORT_ROOT_URL = f"{CISA_ROOT_URL}/news-events/ics-medical-advisories"

CSAF_FILE_RE = re.compile('((?:va|icsa|icsma).*?)\\.json$')

MAX_THREADS = os.cpu_count()


class CSAFRepoUpdateError(Exception):
    """Exception raised when CSAF repository update fails."""
    def __init__(self, repo_path: str):
        super().__init__(f"Failed to update the CISA CSAF repository at '{repo_path}'")
        self.repo_path = repo_path


class CSAFLoader:
    """Handles loading CSAF data into the database."""
    def __init__(
        self,
        database: ThreatActorDatabase,
        repo_root_path: str,
        commit_hash: str
    ) -> None:
        """
        Create a new loader

        :param database: Database to save CSAF details to
        :param repo_root_path: Path to the CSAF repo
        :param commit_hash: Commit hash of the repo being used
        """
        self._database = database
        self._repo_root_path = repo_root_path
        self._commit_hash = commit_hash
        self._country_filter = CountryFilter()
        self._tool_filter = Filter(set(database.get_all_tool_names()))
        self._actor_filter = Filter(set(database.get_all_threat_actor_names()))

    def _save_csaf_task(self, rel_csaf_file_path: str) -> None:
        """
        Parse and save a CSAF into the database

        :param rel_csaf_file_path: Relative path to CSAF to parse to the repo root
        """
        csaf_file_name = rel_csaf_file_path.split(os.sep)[-1]
        logger.debug_msg(f"Parsing '{csaf_file_name}'")
        # load json
        with open(f"{self._repo_root_path}/{rel_csaf_file_path}", 'r', encoding='utf-8') as f:
            data = json.load(f)

        doc = data.get('document', {})
        tracking = doc.get('tracking', {})
        # combine all summaries into single string
        # TODO: add more detailed note tracking?
        summary_notes = [
            n['text'] for n in doc.get('notes', []) if n['category'] == 'summary'
        ]
        summary = '\n'.join(summary_notes).strip()
        referenced_cves = [v['cve'] for v in data.get('vulnerabilities', [])]
        logger.debug_msg(f"Parsed '{csaf_file_name}'")
        # TODO: add link to csaf report cisa website
        csaf = CSAF(
            CSAFType.create(csaf_file_name),
            tracking.get('id'),
            doc.get('title'),
            parser.isoparse(tracking.get('initial_release_date')),
            parser.isoparse(tracking.get('current_release_date')),
            summary
        )
        article_url = None
        # vex don't have articles
        if csaf.type != CSAFType.VEX:
            base_url = (
                CISA_ICSA_REPORT_ROOT_URL if csaf.type == CSAFType.ICSA
                else CISA_ICSM_REPORT_ROOT_URL
            )
            article_url = f"{base_url}/{csaf.id.lower()}"
        # save
        ref_country = self._country_filter.find_keywords(csaf.summary)
        ref_tool = self._tool_filter.find_keywords(csaf.summary)
        ref_actor = self._actor_filter.find_keywords(csaf.summary)
        self._database.insert_csaf(csaf,
                                   self._commit_hash,
                                   datetime.now(timezone.utc),
                                   (
                                       f"{RAW_CISA_CSAF_GITHUB}/{self._commit_hash}/"
                                       f"{rel_csaf_file_path}"
                                   ),
                                   article_url,
                                   referenced_cves,
                                   ref_country,
                                   ref_actor,
                                   ref_tool)
        logger.debug_msg(f"Saved '{csaf_file_name}'")

    def load(self, rel_csaf_file_paths: List[str]) -> None:
        """
        Parse and save CSAFs into the database

        :param rel_csaf_file_paths: List of CSAF paths relative to the root to parse
        """
        # parse all the CSAFs
        csafs_saved = 0
        errors = 0
        with ThreadPoolExecutor(max_workers=MAX_THREADS) as exe:
            futures = [exe.submit(self._save_csaf_task, path) for path in rel_csaf_file_paths]
            for future in logger.get_data_queue(futures, "Parsing CSAFs", "CSAF", is_threaded=True):
                try:
                    future.result()
                    csafs_saved += 1
                except (ValueError, RuntimeError, KeyError) as e:
                    logger.error_exp(e)
                    errors += 1

        logger.info(f"Parsed and saved {csafs_saved} CSAFs with {errors} errors")


def _check_for_csaf_repo_updates(repo_root_path: str, local_commit: str) -> str:
    """
    Check for CSAF repository updates and only updates if needed

    :raises CSAFRepoUpdateError: If failed to get updates
    :param repo_root_path: Path to cloned CISA CSAF repo
    :param local_commit: Commit hash of the local repo
    :return: The commit hash of the updated repo
    """
    logger.info("Checking for updates. . .")
    git_dir = f"{repo_root_path}/.git"
    work_tree = repo_root_path

    try:
        # check for updates via fetch
        fetch_cmd = [
            'git', f'--git-dir={git_dir}', f'--work-tree={work_tree}', 'fetch'
        ]
        subprocess.run(
            fetch_cmd,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        # remote commit hash
        remote_cmd = [
            'git', f'--git-dir={git_dir}', 'rev-parse', '--short', '@{u}'
        ]
        remote_commit = subprocess.run(
            remote_cmd,
            check=True,
            capture_output=True,
            text=True
        ).stdout.strip()
        logger.debug_msg(f"local: {local_commit} | remote: {remote_commit}")
        # if diff, update
        if local_commit != remote_commit:
            logger.info("Update available, pulling. . .")
            pull_cmd = [
                'git', f'--git-dir={git_dir}', f'--work-tree={work_tree}', 'pull'
            ]
            subprocess.run(
                pull_cmd,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )

        logger.info("CISA CSAF repo up to date")
        return remote_commit  # remote now == local
    except subprocess.CalledProcessError as e:
        # wrap any subprocess call
        logger.debug_exp(e)
        raise CSAFRepoUpdateError(repo_root_path) from e


def load_cisa_csaf_repo(
    database: ThreatActorDatabase,
    repo_root_path: str,
    update_repo: bool = False,
    update_csaf: bool = False,
    force: bool = False
) -> None:
    """
    Load the CISA CSAF repo into the database

    :param database: Database to save CSAF results to
    :param repo_root_path: Path to cloned CISA CSAF repo
    :param update_repo: Check CISA CSAF repo for updates (Default: False)
    :param update_csaf: Update if stored CSAF doesn't match local hash (Default: False)
    :param force: Force update, even if it already exists (Default: False)
    """
    try:
        # get local commit,
        git_cmd = [
            'git', f'--git-dir={repo_root_path}/.git', 
            'rev-parse', '--short', '@'
        ]
        commit_hash = subprocess.run(
            git_cmd,
            check=True,
            capture_output=True,
            text=True
        ).stdout.strip()
        # update if requested
        if update_repo:
            commit_hash = _check_for_csaf_repo_updates(repo_root_path, commit_hash)
    except subprocess.CalledProcessError as e:
        logger.fatal(e)
    except CSAFRepoUpdateError as e:
        logger.fatal(e)

    # if not updating everything
    if not force:
        # if updating CSAFs, only skip stored CSAFs that match the local hash
        # (we know they are identical)
        # else skip CSAFs already in the db
        if update_csaf:
            csaf_ids_for_skip = set(database.get_all_csaf_ids(commit_hash))
        else:
            csaf_ids_for_skip = set(database.get_all_csaf_ids())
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
                    csaf_files.append(str(p.relative_to(repo_root_path)))
                    logger.debug_msg(f"Added '{p.name}' to queue")
                else:
                    logger.debug_msg(
                        f"Found '{p.name}', but already in the database, skipping. . ."
                    )
    logger.debug_msg(f"Found {len(csaf_files)} CSAFs to parse")

    # load csafs in parallel
    CSAFLoader(database, repo_root_path, commit_hash).load(csaf_files)
