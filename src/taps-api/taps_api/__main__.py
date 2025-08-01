"""
File: __main__.py

Description: Flask API Server for interacting with the AI models and TAPS db

@author Derek Garcia
"""

from flask import Flask, jsonify, request, Response
from flask_cors import CORS

from dto import ModelDownloadError
from logger import logger
from ollama import DEFAULT_OLLAMA_PORT, DEFAULT_OLLAMA_HOST, Ollama, OllamaServerBusyException

API_VERSION = "/api/v1"
DEFAULT_FLASK_HOST = "localhost"
DEFAULT_FLASK_PORT = 5000


class TapsAPIServer:
    """Flask API server for TAPS threat intelligence operations."""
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
        # TODO: health check to see if service is available
        self._ollama = Ollama(ollama_host, ollama_port)
        # flask config
        self._host = host
        self._port = port
        self._debug = debug
        self._setup_routes()  # create endpoints

    def _setup_routes(self):
        """
        Setup all API endpoints
        """

        @self._app.route(f"{API_VERSION}/model/download", methods=['POST'])
        def download_model():
            """
            Download from ollama to use

            Body Params
                application/json
                model_name: Name of the model to download
                version: Optional version or tag of model to download (Default: latest)
            Return codes
                200: The model has already been downloaded
                202: The job has been started
                400: URL missing from body
                503: Server is at download capacity
            """
            data = request.get_json()  # Parses JSON body into Python dict
            if not data:
                return jsonify({"error": "Invalid JSON"}), 400
            if not data.get('model_name'):
                return jsonify({"error": "Missing 'model_name' parameter"}), 400
            # return model ID if already downloaded
            if self._ollama.model_downloaded(data.get('model_name'), data.get('version', "latest")):
                return Response(status=200)  # TODO: return model id

            try:
                job_id = self._ollama.submit_model_download_job(
                    data.get('model_name'),
                    data.get('version', "latest")
                )
                # return url
                return jsonify(
                    {
                        "status_url": (
                            f"{request.host_url.rstrip('/')}"
                            f"/{API_VERSION}/model/download/{job_id}/status"
                        ),
                        "model_id": job_id
                    }), 202
            except OllamaServerBusyException as e:
                logger.error_exp(e)
                return jsonify({"error_msg": str(e)}), 503

        @self._app.route(f"{API_VERSION}/model/download/<job_id>/status", methods=['GET'])
        def get_download_status(job_id: str):
            """
            Get the status of ollama model download

            :params job_id: The ID of job
            Return codes
                200: Status of model download
                204: There is no queued download task
                500: There was an issue downloading the model
            """
            status = self._ollama.get_download_status(job_id)
            if not status:
                return jsonify({'error': 'Job not found'}), 404
            # return based on status
            if isinstance(status[1], ModelDownloadError):
                return status[1].to_json(), 500

            return status[1].to_json(), 200 if status[0] else 202

        @self._app.route(f"{API_VERSION}/model/list", methods=['GET'])
        def list_downloaded_models():
            """
            List all the available models and their IDs

            Return codes
                200: List of models and their IDs
            """
            return jsonify(self._ollama.list_downloaded_models()), 200

        @self._app.route(f"{API_VERSION}/model/<model_id>/details", methods=['GET'])
        def get_model_details(model_id: str):
            """
            Get details of a specific model

            :param model_id: The ID of the model
            Return codes
                200: The model details
                404: Model not found
            """
            details = self._ollama.get_model_details(model_id)
            if details:
                return jsonify(details), 200
            return Response(status=404)

    def run(self):
        """
        Launch the Flask application
        """
        self._app.run(host=self._host, port=self._port, debug=self._debug, use_reloader=False)
