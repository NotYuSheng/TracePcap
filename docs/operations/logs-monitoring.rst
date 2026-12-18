Logs & Monitoring
=================

Viewing Logs
------------

All services log to stdout/stderr, captured by Docker Compose.

**All services:**

.. code-block:: bash

   docker compose logs -f

**Specific services:**

.. code-block:: bash

   docker compose logs -f tracepcap-backend
   docker compose logs -f tracepcap-frontend
   docker compose logs -f postgres
   docker compose logs -f minio
   docker compose logs -f nginx

Log Levels
----------

The backend uses Spring Boot logging. To increase verbosity, add to your
``docker-compose.yml`` or ``.env``:

.. code-block:: yaml

   environment:
     LOGGING_LEVEL_ROOT: DEBUG

For production, keep the default ``INFO`` level to avoid excessive log volume.

Log lines carry their level and logger, e.g.
``2026-12-18 07:17:12 WARN  [VirusTotalScanner] - …``, so log tools can tell an
``ERROR`` from a message that mentions one.

The prod profile logs to stdout only. Set ``LOG_FILE=true`` to also keep a
rotating file in ``LOG_DIR`` (default ``/app/logs``); mount a volume there, or the
file goes with the container.

Health Checks
-------------

Each service in ``docker-compose.yml`` defines a Docker health check. The backend's
is its readiness probe, ``/actuator/health/readiness``: up once Spring has started
and the database answers. ``/actuator/health/liveness`` says only that the process
is alive. Kubernetes probes use the same two. You can inspect health status with:

.. code-block:: bash

   docker compose ps

A service in ``unhealthy`` state indicates a startup failure or runtime error.
Check its logs first:

.. code-block:: bash

   docker compose logs tracepcap-backend --tail=100

Restarting Services
-------------------

.. code-block:: bash

   # Restart all services
   docker compose restart

   # Restart a specific service
   docker compose restart tracepcap-backend

Monitoring Disk Usage
---------------------

PCAP files can be large. Monitor MinIO storage with:

.. code-block:: bash

   docker exec tracepcap-minio mc du minio/tracepcap-files

And PostgreSQL database size:

.. code-block:: bash

   docker exec tracepcap-postgres \
     psql -U tracepcap_user tracepcap -c "\l+"

Metrics
-------

The backend serves Prometheus metrics at ``/actuator/prometheus`` on port 8080,
inside the deployment only: nginx proxies ``/api``, never ``/actuator``. With
authentication on, the endpoint stays open to scrapers, which can't sign in.

Besides the JVM, HTTP, and database pool metrics Spring Boot provides, TracePcap
publishes its own:

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Metric
     - What it counts
   * - ``tracepcap_analysis_queued``
     - Captures waiting for an analysis thread. Growing means uploads outpace analysis.
   * - ``tracepcap_analysis_running``
     - Captures being analysed now.
   * - ``tracepcap_files{status}``
     - Captures by status: ``uploading``, ``processing``, ``completed``, ``failed``.
   * - ``tracepcap_storage_bytes``
     - Bytes of the captures held.
   * - ``tracepcap_ai_jobs{status}``
     - AI jobs this instance holds: ``waiting``, ``running``, ``done``, ``failed``, ``cancelled``.

Capture counts are read from the database at most every 30 seconds, however often
Prometheus scrapes.

The Observability Overlay
-------------------------

``docker-compose.observability.yml`` adds Prometheus, Loki, Promtail, and Grafana,
with TracePcap's dashboard provisioned: the analysis queue, captures and storage,
AI jobs, API traffic and latency, JVM heap, database connections, and the backend's
warnings and errors from its logs. It is opt-in and works offline: Grafana's update,
plugin, and telemetry checks are off.

.. code-block:: bash

   GRAFANA_ADMIN_PASSWORD=choose-one \
     docker compose -f docker-compose.yml -f docker-compose.observability.yml up -d

Grafana then answers on ``http://127.0.0.1:3000`` (user ``admin``). It won't start
without ``GRAFANA_ADMIN_PASSWORD``, and binds to localhost unless ``GRAFANA_BIND``
says otherwise; ``GRAFANA_PORT`` moves it if 3000 is taken. Prometheus keeps
``PROMETHEUS_RETENTION`` of metrics (default ``30d``) and Loki 30 days of logs.

Promtail reads container logs through the Docker socket (read-only) and keeps only
TracePcap's own containers, those named ``tracepcap-*``: other projects on the same
host aren't collected.

For an offline bundle, ``scripts/pull-and-save-images.sh`` offers to include these
images (``INCLUDE_OBSERVABILITY=true`` skips the prompt).

