FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY netguard ./netguard
COPY dashboard ./dashboard
COPY scripts ./scripts

# Bake a demo model into the image so it runs out of the box.
# Mount ./models over /app/models to use a model trained on CIC-IDS2017 instead.
RUN python -m netguard.train --synthetic 20000

RUN useradd --create-home netguard && mkdir -p /app/data && chown -R netguard /app
USER netguard

EXPOSE 8000
HEALTHCHECK CMD python -c "import httpx; httpx.get('http://localhost:8000/health').raise_for_status()"
CMD ["uvicorn", "netguard.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
