"""
File: ollama.py

Description: 

@author Derek Garcia
"""
import base64
import hashlib
import json
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from typing import Tuple, Callable, Dict, List, Any

import requests

from api.dto import ModelDownloadStatus, ModelDownloadError
from util.logger import logger

# ollama details
DEFAULT_OLLAMA_HOST = "localhost"
DEFAULT_OLLAMA_PORT = 11434
# endpoints
OLLAMA_LIBRARY = "https://ollama.com/library"
OLLAMA_MODEL_ENDPOINT = "api/pull"
OLLAMA_PROFILE_ENDPOINT = "api/generate"

MAX_WORKERS = os.cpu_count()
MAX_CONCURRENT_DOWNLOADS = 3


class OllamaServerBusyException(Exception):
    """Exception raised when Ollama server is busy with other requests."""

    def __init__(self):
        super().__init__("Ollama model server busy, try again later")


class Ollama:
    """Client interface for interacting with Ollama LLM service."""

    def __init__(self, ollama_host: str = DEFAULT_OLLAMA_HOST,
                 ollama_port: int = DEFAULT_OLLAMA_PORT,
                 max_concurrent_downloads: int = MAX_CONCURRENT_DOWNLOADS):
        """
        Init new task

        :param ollama_host: Host of ollama server (Default: localhost)
        :param ollama_port: Host of ollama port (Default: 11434)
        :param max_concurrent_downloads: Maximum number of models allowed to be downloaded at once (Default: 3)
        """
        self._ollama_root = f"http://{ollama_host}:{ollama_port}"
        self._threadpool = ThreadPoolExecutor(max_workers=MAX_WORKERS)
        # todo - add purging system so old jobs don't take up so much space
        self._download_jobs: Dict[str: DownloadModelJob] = {}
        self._job_lock = Lock()
        self._active_model_downloads: Dict[str, str] = {}
        self._model_lookup: Dict[str, Tuple[str, str]] = {}
        self._max_concurrent_downloads = max_concurrent_downloads

    def _remove_active_download(self, model_id: str) -> None:
        """
        Wrapper callback function for jobs to decrement as soon as they finish

        :param model_id: The once model download job to remove
        """
        self._active_model_downloads.pop(model_id)

    def _get_model_name_version(self, model_id: str) -> Tuple[str, str] | None:
        """
        Get the model name and version from the model ID

        :param model_id: The model ID to inverse
        :raise HTTPError: if failed to access ollama API
        :return: The model name and version, None if not found
        """
        # return cached id if available
        if model_id in self._model_lookup:
            return self._model_lookup[model_id]
        # else check api
        response = requests.get(f"{self._ollama_root}/api/tags")
        response.raise_for_status()
        for model in response.json()['models']:
            name_version = tuple(model['model'].split(':'))
            if name_version not in self._model_lookup.values():
                self._model_lookup[_generate_model_id(*name_version)] = name_version
                return name_version
        # no model found
        return None

    def model_downloaded(self, model_name: str, version: str = "latest") -> bool:
        """
        Check if model downloaded

        :param model_name: Name of the model to download
        :param version: Optional version of the model to download (Default: "latest")
        :raise HTTPError: if failed to access ollama API
        :return: True if model already downloaded, False otherwise
        """
        # todo - can use /api/show
        response = requests.get(f"{self._ollama_root}/api/tags")
        response.raise_for_status()
        return f"{model_name}:{version}" in {m['model'] for m in response.json()['models']}

    def submit_model_download_job(self, model_name: str, version: str) -> str:
        """
        Submit model for download. If the model has already been submitted, the corresponding job id will
        be returned instead

        :param model_name: Name of the model to download
        :param version: Optional version of the model to download
        :raise OllamaServerBusyException: If max concurrent downloads exceeded
        :return: job id to check for updates
        """
        # return job id of model download if already running
        model_id = _generate_model_id(model_name, version)
        if model_id in self._active_model_downloads:
            logger.debug_msg(f"Model '{model_id}:{version}' submitted for download, returning job id")
            return self._active_model_downloads[model_id]

        with self._job_lock:
            # raise error if attempt to start more downloads than allowed
            if len(self._active_model_downloads) >= self._max_concurrent_downloads:
                raise OllamaServerBusyException()
            # else start job
            job_id = _generate_uuid()
            self._active_model_downloads[model_id] = job_id  # mark job as active
        # submit job
        download_job = DownloadModelJob(model_id, self._remove_active_download)
        self._threadpool.submit(download_job.download_model, self._ollama_root, model_name, version)
        self._download_jobs[job_id] = download_job
        return job_id

    # todo - replace with job
    def profile(self, model_id: str, threat_actor: str, context: List[Tuple[str, ...]]) -> str:
        """
        Generate a threat profile based off data provided

        :param model_id: ID of the model to use for profile
        :param threat_actor: ID of the threat actor to use for profile
        :param context: List of context to provide the model
        :return: profile of actor
        """
        # build prompt
        prompt = "[BEGIN CONTEXT]\n"
        for row in context:
            prompt += f"===\n{row[0]}\n{row[1]}\n==="
        prompt += "[END CONTEXT]"

        # build payload
        model_name, version = self._model_lookup[model_id]
        payload = {
            "model": model_name,
            "version": version,
            "system": "You are an expert security analyst for threat intelligence",
            "prompt": f"{prompt}\nUsing the provided context, create a detailed threat profile for {threat_actor}, "
                      f"complete with common behaviors and traits unique to {threat_actor}.",
            "stream": False
        }

        # send to ollama
        endpoint_url = f"{self._ollama_root}/{OLLAMA_PROFILE_ENDPOINT}"
        response = requests.post(endpoint_url, json=payload)
        response.raise_for_status()
        return response.json()["response"]

    def _purge_completed_jobs(self) -> None:
        """
        Remove completed download jobs to free up memory.
        This prevents old jobs from accumulating indefinitely.
        """
        with self._job_lock:
            completed_jobs = [
                job_id for job_id, job in self._download_jobs.items()
                if job.is_done
            ]
            for job_id in completed_jobs:
                self._download_jobs.pop(job_id, None)

    def get_download_status(
            self, job_id: str
    ) -> Tuple[bool, ModelDownloadStatus | ModelDownloadError] | None:
        """
        Get the status of the downloaded model

        :return: if the job is complete and ModelDownloadStatus if in progress,
                 else ModelDownloadError if error, or None if job dne
        """
        job = self._download_jobs.get(job_id)
        if not job:
            return None
        return job.is_done, job.get_status()

    def list_downloaded_models(self) -> List[Dict[Any, Any]]:
        """
        Get the list of all downloaded models and their details

        todo - make proper DTOs
        :raise HTTPError: if failed to access ollama API
        :return: List of downloaded models and their details
        """
        response = requests.get(f"{self._ollama_root}/api/tags")
        response.raise_for_status()
        local_models = []
        for model in response.json()['models']:
            name, version = model['model'].split(':')
            model_id = _generate_model_id(name, version)
            data = {
                "name": name,
                "version": version,
                "model_id": model_id  # model uid used by this api
            }
            # add to lookup if not added
            if model_id not in self._model_lookup:
                self._model_lookup[model_id] = (name, version)
            local_models.append(data)
        return local_models

    def get_model_details(self, model_id: str) -> Dict[Any, Any] | None:
        """
        Get the list of all downloaded models and their details

        todo - make proper DTOs
        :param model_id: The ID of the model
        :raise HTTPError: if failed to access ollama API
        :return: List of downloaded models and their details
        """
        name_version = self._get_model_name_version(model_id)
        # dne
        if not name_version:
            return None
        payload = {"name": name_version[0], "version": name_version[1]}
        response = requests.post(f"{self._ollama_root}/api/show", json=payload)
        response.raise_for_status()
        return response.json()['details']


class DownloadModelJob:

    def __init__(self, model_id: str, end_download_callback: Callable[[str], None]):
        """
        Create a new job

        :param model_id: The ID of this model
        :param end_download_callback: Callback function to indicate that the download is done
        """
        self._model_id = model_id
        self._end_download_callback = end_download_callback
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
        logger.info(f"Downloading model '{model_name}:{version}'")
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
            logger.info(f"Downloaded model '{model_name}:{version}'")
        except Exception as e:
            # catch just to ensure always reset
            logger.error_exp(e)
            self._exception = e
        finally:
            self._is_done = True
            self._end_download_callback(self._model_id)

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


def _generate_model_id(model_name: str, version: str) -> str:
    """
    Generate a 7 character unique and repeatable model id for a given model name and version

    :param model_name: Name of model
    :param version: Version of model
    """
    combined = f"{model_name}:{version}"
    salt = combined[len(combined) // 3:][::-1]  # pseudo salt for security
    return hashlib.md5(f"{combined}:{salt}".encode('utf-8')).hexdigest()[:7]
