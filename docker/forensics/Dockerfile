# NEXTRACE forensics worker: Zeek + Python pipeline. Built from the official Zeek LTS image so the
# enrichment stage has a supported `zeek` on PATH; the Python package is installed into a venv.
#
#   docker build -f docker/forensics/Dockerfile -t nextrace-forensics .
#   docker compose -f docker-compose.forensics.yml up --build
FROM zeek/zeek:lts

ENV DEBIAN_FRONTEND=noninteractive \
    PATH="/opt/venv/bin:/usr/local/zeek/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    NEXTRACE_FORENSICS_ZEEK_SCRIPTS=/opt/nextrace/zeek/nextrace.zeek \
    NEXTRACE_FORENSICS_WORK_ROOT=/var/lib/nextrace/forensics \
    NEXTRACE_OBJECT_STORE_ROOT=/var/lib/nextrace/objects

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv python3-pip libpq5 ca-certificates git \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m venv /opt/venv \
 && pip install --no-cache-dir --upgrade pip GitPython semantic-version   # zkg's runtime dependencies

# Zeek policy used by stage 2/3/4/6. Scan detection: Zeek <6 bundled policy/misc/scan; Zeek 6+ moved that
# logic to packages, of which zeek/ncsa/bro-simple-scan (Scan::Port_Scan / Scan::Address_Scan notices)
# is the maintained one. If neither is available the build still succeeds and stage 4 runs TRW alone.
COPY docker/forensics/nextrace.zeek /opt/nextrace/zeek/nextrace.zeek
RUN P=/opt/nextrace/zeek/scan-policy.zeek; \
    if zeek -b misc/scan >/dev/null 2>&1; then echo '@load misc/scan' > $P; \
    elif (zkg autoconfig --force >/dev/null 2>&1 && zkg install --force zeek/ncsa/bro-simple-scan 2>&1 | tail -1); then echo '@load packages' > $P; \
    else echo '# scan policy unavailable in this Zeek build; TRW detector only' > $P; fi \
 && zeek /opt/nextrace/zeek/nextrace.zeek -e 'print "nextrace.zeek loads";'

WORKDIR /opt/nextrace/app
COPY pyproject.toml README.md alembic.ini ./
COPY nextrace ./nextrace
COPY migrations ./migrations
COPY scripts ./scripts
RUN pip install --no-cache-dir .

RUN useradd --system --uid 10001 --create-home nextrace \
 && mkdir -p /var/lib/nextrace/forensics /var/lib/nextrace/objects \
 && chown -R nextrace:nextrace /var/lib/nextrace
USER nextrace
VOLUME ["/var/lib/nextrace/objects", "/var/lib/nextrace/forensics"]

HEALTHCHECK --interval=60s --timeout=10s --retries=3 CMD python -c "import nextrace.modules.forensics.engine" || exit 1
CMD ["python", "scripts/forensics_worker.py"]
