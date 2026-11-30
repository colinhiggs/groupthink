# Groupthink, served by gunicorn.
#
# Build:   docker build -t groupthink .
# Run:     docker run -p 8000:8000 -v groupthink-data:/data groupthink
#
# Configuration comes from the environment and, optionally, a config file
# named by GROUPTHINK_CONFIG — see docs/admin-guide.md. Nothing secret is baked
# into the image: pass secrets at run time (in Kubernetes, from a Secret; see
# "Running in Kubernetes" in the admin guide).

FROM python:3.12-slim

# No .pyc files (the root filesystem may be read-only), and logs straight to
# the container's output rather than held in a buffer.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Dependencies first, so a code change doesn't reinstall them.
COPY requirements.txt .
RUN pip install -r requirements.txt gunicorn==23.0.0

# The application only: tests, docs and local state stay out (see .dockerignore).
COPY *.py schema.sql ./
COPY static/ static/
COPY templates/ templates/

# An unprivileged user, matching runAsUser in the Kubernetes example, and the
# one place it writes: the database volume.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin groupthink \
    && mkdir /data && chown groupthink /data
USER 10001

# A real directory by default. LDAP_MOCK=1 is for trying it out only.
ENV LDAP_MOCK=0 \
    GROUPTHINK_DB=/data/groupthink.db

VOLUME /data
EXPOSE 8000

# Several workers share the one SQLite file, which is fine within one machine.
# --preload imports the application once, before the workers start, so the
# database is created and upgraded by one process rather than by every worker
# racing to do it.
CMD ["gunicorn", "--preload", "--bind", "0.0.0.0:8000", "--workers", "2", "--access-logfile", "-", "app:app"]
