# syntax=docker/dockerfile:1
FROM python:3.12-slim as builder

WORKDIR /build

# System dependencies for building wheels
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Install python dependencies locally
COPY requirements.txt .
RUN pip install --user --no-cache-dir -r requirements.txt

# --- Final Production Stage ---
FROM python:3.12-slim

# Create a non-root user for security best practices
RUN groupadd -r appgroup && useradd -r -g appgroup -d /home/appuser -s /sbin/nologin appuser

# Set working directory
WORKDIR /app

# Copy installed dependencies from builder
COPY --from=builder --chown=appuser:appgroup /root/.local /home/appuser/.local

# Configure environment variables
ENV PATH=/home/appuser/.local/bin:$PATH
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Copy the application source code
COPY --chown=appuser:appgroup . .

# Switch to non-root user
USER appuser

# Expose the API port
EXPOSE 8080

# Run the FastAPI application using Uvicorn
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
