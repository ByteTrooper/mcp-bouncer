# The same app as `bash run.sh --ui`, on a host instead of 127.0.0.1.
#
# Nothing about the local demo changes: this only sets the bind address, the
# port the host routes to, and the scenario the console already defaults to.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    BOUNCER_SCENARIO=company \
    BOUNCER_BIND=0.0.0.0 \
    BOUNCER_PORT=7860

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . ./

EXPOSE 7860
CMD ["python", "api.py"]
