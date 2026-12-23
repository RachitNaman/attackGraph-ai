# Backend image: FastAPI + the LangGraph analysis pipeline.
# Built and run by the root docker-compose.yml.

FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Dependencies first, so editing application code does not reinstall them.
COPY requirements.txt ./
RUN pip install -r requirements.txt

# Application code and the development seed scripts.
COPY app ./app
COPY scripts ./scripts

# Run as a non-root user.
RUN useradd --create-home --uid 10001 appuser \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

# No --reload in the image: it is a production-style process. The Compose
# file supplies configuration through environment variables, so no .env is
# baked into the image.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
