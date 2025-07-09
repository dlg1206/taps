"""
File: ollama.py

Description: 

@author Derek Garcia
"""
import base64
import json
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Tuple

import requests
from taps_shared.logger import logger

from dto import ModelDownloadStatus, ModelDownloadError

# ollama details
DEFAULT_OLLAMA_HOST = "localhost"
DEFAULT_OLLAMA_PORT = 11434
# endpoints
OLLAMA_LIBRARY = "https://ollama.com/library"
OLLAMA_MODEL_ENDPOINT = "api/pull"

MAX_WORKERS = os.cpu_count()


class Ollama:
    def __init__(self, ollama_host: str, ollama_port: int):
        """
        Init new task

        :param ollama_host: Host of ollama server (Default: localhost)
        :param ollama_port: Host of ollama port (Default: 11434)
        """
        self._ollama_root = f"http://{ollama_host}:{ollama_port}"
        self._threadpool = ThreadPoolExecutor(max_workers=MAX_WORKERS)
        # todo - add purging system so old jobs don't take up so much space
        self._download_jobs: dict[str: DownloadModelJob] = {}

    def model_downloaded(self, model_name: str, version: str = "latest") -> bool:
        """
        Check if model downloaded

        :param model_name: Name of the model to download
        :param version: Optional version of the model to download (Default: "latest")
        :raise HTTPError: if failed to access ollama API
        :return: True if model already downloaded, False otherwise
        """
        response = requests.get(f"{self._ollama_root}/api/tags")
        response.raise_for_status()
        return f"{model_name}:{version}" in {m['model'] for m in response.json()['models']}

    def submit_model_download_job(self, model_name: str, version: str) -> str:
        """
        Submit model for download

        :param model_name: Name of the model to download
        :param version: Optional version of the model to download
        :return: job id to check for updates
        """
        # todo - add hard concurrent download limit
        # todo - prevent dup // pulls
        job_id = _generate_uuid()
        download_job = DownloadModelJob()
        self._threadpool.submit(download_job.download_model, self._ollama_root, model_name, version)
        self._download_jobs[job_id] = download_job
        return job_id

    def get_download_status(self, job_id: str) -> Tuple[bool, ModelDownloadStatus | ModelDownloadError] | None:
        """
        Get the status of the downloaded model

        :return: if the job is complete and ModelDownloadStatus if in progress, else ModelDownloadError if error, or None if job dne
        """
        job = self._download_jobs.get(job_id)
        if not job:
            return None
        return job.is_done, job.get_status()


class DownloadModelJob:

    def __init__(self):
        """
        Create a new job
        """
        self._is_done = False
        self._exception = None
        self._ollama_status = "queued"
        self._completed = 0
        self._total = 0
        self._progress = 0.0

    def download_model(self, ollama_root: str, model_name: str, version: str = "latest") -> None:
        """
        Download a model from Ollama

        :param ollama_root: root url of Ollama server
        :param model_name: Name of model to download
        :param version: Optional version to download (Default: "latest")
        """
        # build payload
        payload = {"name": model_name, "version": version}
        try:
            # download model
            with requests.post(f"{ollama_root}/{OLLAMA_MODEL_ENDPOINT}", json=payload, stream=True) as r:
                logger.debug_msg(f"Downloading '{model_name}{f':{version}' if version else ''}' | {r.url}")
                r.raise_for_status()
                # track status
                for line in r.iter_lines():
                    if not line:
                        continue
                    data = json.loads(line.decode())
                    # raise error if dne occurs
                    if "error" in data:
                        raise Exception(data["error"])

                    self._ollama_status = data.get("status", self._ollama_status)
                    # update object
                    if "completed" in data and "total" in data:
                        self._completed = data["completed"]
                        self._total = data["total"]
                        if self._total > 0:
                            self._progress = round(100 * self._completed / self._total, 2)
        except Exception as e:
            # catch just to ensure always reset
            logger.error_exp(e)
            self._exception = e
        finally:
            self._is_done = True

    def get_status(self) -> ModelDownloadStatus | ModelDownloadError:
        """
        Get the status of the downloaded model

        :return: ModelDownloadStatus if in progress, else ModelDownloadError if error
        """
        # report error
        if self._exception:
            return ModelDownloadError(type(self._exception).__name__, str(self._exception))
        # else get status
        return ModelDownloadStatus(
            self._ollama_status,
            self._progress,
            self._completed,
            self._total
        )

    @property
    def is_done(self) -> bool:
        return self._is_done


def _generate_uuid() -> str:
    """
    Generate a 7 character short uuid for job ids

    :return: A short uuid
    """
    u = uuid.uuid4()
    return base64.urlsafe_b64encode(u.bytes).rstrip(b'=').decode('ascii').lower()[:7]
