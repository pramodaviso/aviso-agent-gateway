FROM python:3.12-slim-bookworm
RUN pip install --no-cache-dir "mcp>=1.20,<2"
COPY server.py /app/server.py
USER 10001
CMD ["python", "/app/server.py"]
