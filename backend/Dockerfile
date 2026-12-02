FROM python:3.11-slim

# Prevent Python from writing bytecode and buffering logs.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
ENV HOME=/tmp

# Create a non-root application user.
RUN addgroup --system appgroup && \
    adduser --system --ingroup appgroup appuser

# Install runtime dependencies.
COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

# Copy application source.
COPY app ./app
COPY main.py .

# Run as a non-root user.
USER appuser

EXPOSE 8000
# Check whether the API is responding.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"]

# Start the FastAPI application.
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
