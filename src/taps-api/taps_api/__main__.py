"""
File: __main__.py

Description: Flask API Server for interacting with the AI models and TAPS db

@author Derek Garcia
"""
import json
import threading

import requests
from flask import Flask, jsonify, request
from flask_cors import CORS

from dto import ModelDownloadStatus, ModelDownloadError
# from util.logger import logger    # todo -move to shared

API_VERSION = "/api/v1"
DEFAULT_FLASK_HOST = "localhost"
DEFAULT_FLASK_PORT = 5000

# ollama details
DEFAULT_OLLAMA_HOST = "localhost"
DEFAULT_OLLAMA_PORT = 11434
# endpoints
OLLAMA_LIBRARY = "https://ollama.com/library"
OLLAMA_MODEL_ENDPOINT = "api/pull"


class DownloadModelTask:
    def __init__(self, ollama_host: str, ollama_port: int):
        """
        Init new task

        :param ollama_host: Host of ollama server (Default: localhost)
        :param ollama_port: Host of ollama port (Default: 11434)
        """
        self._ollama_root = f"http://{ollama_host}:{ollama_port}"
        self._is_done = False
        self._exception = None
        self._ollama_status = "queued"
        self._completed = 0
        self._total = 0
        self._progress = 0.0

    def _download_model(self, model_name: str, version: str | None) -> None:
        """
        Download a model from Ollama

        :param model_name: Name of model to download
        :param version: Optional version to download
        """
        # build payload
        payload = {"name": model_name}
        if version:
            payload.update({"version": version})
        try:
            # download model
            with requests.post(f"{self._ollama_root}/{OLLAMA_MODEL_ENDPOINT}", json=payload, stream=True) as r:
                # logger.debug_msg(f"Downloading '{model_name}{f':{version}' if version else ''}' | {r.url}")
                r.raise_for_status()
                # track status
                for line in r.iter_lines():
                    if not line:
                        continue
                    data = json.loads(line.decode())
                    self._ollama_status = data.get("status", self._ollama_status)
                    # update object
                    if "completed" in data and "total" in data:
                        self._completed = data["completed"]
                        self._total = data["total"]
                        if self._total > 0:
                            self._progress = round(100 * self._completed / self._total, 2)
        except Exception as e:
            # catch just to ensure always reset
            # logger.error_exp(e)
            self._exception = e
        finally:
            self._is_done = True

    def get_download_status(self) -> ModelDownloadStatus | ModelDownloadError:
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

    def start(self, model_name: str, version: str | None = None) -> None:
        """
        Create a thread to download model
        """
        threading.Thread(target=self._download_model, args=(model_name, version)).start()

    @property
    def is_done(self) -> bool:
        """
        get if task is done
        """
        return self._is_done


class TapsAPIServer:
    def __init__(self,
                 host: str = DEFAULT_FLASK_HOST,
                 port: int = DEFAULT_FLASK_PORT,
                 ollama_host: str = DEFAULT_OLLAMA_HOST,
                 ollama_port: int = DEFAULT_OLLAMA_PORT,
                 debug: bool = False):
        """
        Create a new Flask API Server for TAPS cli

        :param host: Host of flask server (Default: localhost)
        :param port: Port of flask server (Default: 5000)
        :param ollama_host: Host of ollama server (Default: localhost)
        :param ollama_port: Host of ollama port (Default: 11434)
        :param debug: Enable debug mode (Default: False)
        """
        # flask setup
        self._app = Flask(__name__)
        CORS(self._app)
        # ollama config
        self._download_task = None
        self._ollama_host = ollama_host
        self._ollama_port = ollama_port
        # flask config
        self._host = host
        self._port = port
        self._debug = debug
        self._setup_routes()  # create endpoints

    def _setup_routes(self):
        """
        Setup all API endpoints
        """

        @self._app.route(f"{API_VERSION}/download/model", methods=['POST'])
        def download_model():
            """
            Download from ollama to use

            Body Params
                application/json
                model_name: Name of the model to download
                version: Optional version or tag of model to download (Default: None)
            Return codes
                202: The job has been started
                400: URL missing from body
                503: Another model is already being downloaded
            """
            data = request.get_json()  # Parses JSON body into Python dict
            if not data:
                return jsonify({"error": "Invalid JSON"}), 400
            if not data.get('model_name'):
                return jsonify({"error": "Missing 'model_name' parameter"}), 400
            # for now - only download 1 model at a time. Can start new task if done
            if self._download_task and not self._download_task.is_done:
                return jsonify({"error": "Sever downloading a model"}), 503
            # start download
            self._download_task = DownloadModelTask(self._ollama_host, self._ollama_port)
            self._download_task.start(data.get('model_name'), data.get('version'))

            return jsonify({"status_url": f"http://{self._host}:{self._port}/{API_VERSION}/download/status"}), 202

        @self._app.route(f"{API_VERSION}/download/status", methods=['GET'])
        def get_download_status():
            """
            Get the status of ollama model download

            Return codes
                200: Status of model download
                204: There is no queued download task
                500: There was an issue downloading the model
            """
            if not self._download_task:
                return jsonify({"status": "idle"}), 204
            # return based on status
            status = self._download_task.get_download_status()
            if isinstance(status, ModelDownloadError):
                return status.to_json(), 500
            return status.to_json(), 200

    def run(self):
        """
        Launch the Flask application
        """
        self._app.run(host=self._host, port=self._port, debug=self._debug, use_reloader=False)
