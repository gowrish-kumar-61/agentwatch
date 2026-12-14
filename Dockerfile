# agentwatch: stdlib-only Python, no pip installs. Base image pinned by digest (python:3.12-slim, 2026-11-28).
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN useradd --system --uid 10001 --create-home aw
COPY agentwatch.py test_agentwatch.py /app/
RUN python /app/test_agentwatch.py
USER aw
WORKDIR /data
VOLUME /data
# Token comes from the environment at run time (read-only, public-repo scope); it is never baked into the image.
ENTRYPOINT ["python", "-u", "/app/agentwatch.py", "--db", "/data/agentwatch.db"]
CMD ["live"]
