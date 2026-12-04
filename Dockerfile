# Python runtime; rebuild regularly to receive base-image and Debian updates.
FROM python:3.12-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libcap2-bin nginx tini whois \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 egolpe \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin egolpe \
    && install -d -o egolpe -g egolpe -m 0700 /data \
    && setcap 'cap_net_bind_service=+ep' /usr/sbin/nginx

WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --require-hashes -r requirements.txt \
    && python -m pip check

# Only the backend runtime files belong in the image; no datasets, exports, or secrets.
COPY main.py core.py safe_fetch.py media_authenticity.py telegram_bot.py nginx.conf start.sh ./
COPY database/*.py ./database/

USER 10001:10001
EXPOSE 80 8080
ENTRYPOINT ["/usr/bin/tini", "-g", "--"]
CMD ["bash", "/app/start.sh"]
