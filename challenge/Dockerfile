FROM python:3.12-slim

RUN useradd -m -u 1000 gridops

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
COPY internal_service.py .
COPY templates/ templates/
COPY static/ static/

# The flag comes from the CTF_FLAG build arg (set via .env / docker-compose),
# never from a plaintext file in the build context. There is no flag file in
# the source tree -- it only exists inside the built image, reachable only
# by exploiting the SSRF + insecure-deserialization chain.
ARG CTF_FLAG
RUN mkdir -p challenge && echo "$CTF_FLAG" > challenge/flag.txt

RUN mkdir -p uploads && chown -R gridops:gridops /app
USER gridops

EXPOSE 5000
# Port 8500 (the internal alert-sync node) is intentionally never published.

CMD ["python", "app.py"]
