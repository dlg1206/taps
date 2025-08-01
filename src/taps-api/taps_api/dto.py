"""
File: dto.py

Description: 

@author Derek Garcia
"""
from abc import ABC
from dataclasses import asdict, dataclass

from flask import jsonify, Response


class FlaskJsonSerializable(ABC):
    """
    Wrapper to serialize a Flask JSON response
    """

    def to_json(self) -> Response:
        """Convert the request object to JSON response."""
        return jsonify(asdict(self))


@dataclass
class ModelDownloadStatus(FlaskJsonSerializable):
    """
    DTO for model download status
    """
    status: str
    progress: float
    completed: int
    total: int


@dataclass
class ModelDownloadError(FlaskJsonSerializable):
    """
    DTO for model download error
    """
    exception: str
    error_msg: str
