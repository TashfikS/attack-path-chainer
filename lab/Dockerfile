FROM python:3.13-slim
RUN pip install --no-cache-dir fastapi uvicorn httpx
WORKDIR /lab
COPY gateway.py billing.py ./
