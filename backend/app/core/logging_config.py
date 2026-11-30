
import json
import logging
import os
import sys
from contextvars import ContextVar
from datetime import datetime, timezone


# Stores the request ID for the current asynchronous request.
request_id_var: ContextVar[str | None] = ContextVar(
    "request_id",
    default=None
)


class RequestContextFilter(logging.Filter):
    """Attach request context to every log record."""

    def filter(self, record):
        if not hasattr(record, "request_id"):
            record.request_id = request_id_var.get()

        return True


class JSONFormatter(logging.Formatter):
    """Format application logs as structured JSON."""

    def format(self, record):
        log_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage()
        }

        optional_fields = (
            "request_id",
            "method",
            "path",
            "status_code",
            "duration_ms",
            "event"
        )

        for field in optional_fields:
            value = getattr(record, field, None)

            if value is not None:
                log_data[field] = value

        if record.exc_info:
            log_data["exception"] = self.formatException(
                record.exc_info
            )

        return json.dumps(log_data, ensure_ascii=False)


class StackGuardStreamHandler(logging.StreamHandler):
    """Custom handler for StackGuard application logs."""


def configure_logging():
    """Configure centralized application logging."""

    level_name = os.getenv("LOG_LEVEL", "INFO").upper()
    log_level = getattr(logging, level_name, logging.INFO)

    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)

    if not any(
        isinstance(handler, StackGuardStreamHandler)
        for handler in root_logger.handlers
    ):
        handler = StackGuardStreamHandler(sys.stdout)
        handler.setFormatter(JSONFormatter())
        handler.addFilter(RequestContextFilter())

        root_logger.addHandler(handler)
