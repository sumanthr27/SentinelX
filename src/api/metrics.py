import time

from fastapi import Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

from src.siem.db import get_connection

REQUEST_COUNT = Counter(
    "sentinelx_api_requests_total",
    "Total HTTP requests handled by SentinelX API",
    ["method", "endpoint", "status_code"],
)

REQUEST_LATENCY = Histogram(
    "sentinelx_api_request_duration_seconds",
    "HTTP request latency in seconds",
    ["method", "endpoint"],
)

EVENTS_GAUGE = Gauge("sentinelx_security_events_total", "Total normalized security events stored")
ALERTS_GAUGE = Gauge("sentinelx_alerts_total", "Total SIEM alerts stored")
ANOMALIES_GAUGE = Gauge("sentinelx_ml_anomalies_total", "Total ML anomalies detected")
OPEN_INCIDENTS_GAUGE = Gauge("sentinelx_open_incidents_total", "Currently open incident tickets")


def setup_metrics(app) -> None:
    @app.middleware("http")
    async def track_requests(request: Request, call_next):
        start = time.perf_counter()
        response = await call_next(request)
        duration = time.perf_counter() - start
        endpoint = request.url.path
        if endpoint != "/metrics":
            REQUEST_COUNT.labels(request.method, endpoint, str(response.status_code)).inc()
            REQUEST_LATENCY.labels(request.method, endpoint).observe(duration)
        return response

    @app.get("/metrics")
    def prometheus_metrics() -> Response:
        try:
            with get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        SELECT
                            (SELECT COUNT(*) FROM security_events),
                            (SELECT COUNT(*) FROM alerts),
                            (SELECT COUNT(*) FROM ml_predictions WHERE is_anomaly = TRUE),
                            (SELECT COUNT(*) FROM incidents WHERE status = 'Open');
                    """)
                    events, alerts, anomalies, open_inc = cur.fetchone()
                    EVENTS_GAUGE.set(events)
                    ALERTS_GAUGE.set(alerts)
                    ANOMALIES_GAUGE.set(anomalies)
                    OPEN_INCIDENTS_GAUGE.set(open_inc)
        except Exception:
            pass
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)