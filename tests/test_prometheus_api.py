import sys
from pathlib import Path
from unittest.mock import Mock

import pytest


INCIDENT_ENGINE_DIR = Path(__file__).resolve().parents[1] / "incident-engine"
sys.path.insert(0, str(INCIDENT_ENGINE_DIR))

import analyzer
import prometheus_api


def test_unknown_availability_makes_monitoring_incomplete(monkeypatch):
    monkeypatch.setattr(
        analyzer,
        "get_application_metrics",
        lambda: {
            "availability": None,
            "http_5xx_rate": 0.0,
            "http_5xx_ratio": 0.0,
            "p95_latency": 0.0,
        },
    )
    monkeypatch.setattr(analyzer, "get_endpoint_latency", lambda: [])
    monkeypatch.setattr(analyzer, "get_endpoint_errors", lambda: [])
    monkeypatch.setattr(analyzer, "get_endpoint_error_rates", lambda: [])
    monkeypatch.setattr(analyzer, "get_endpoint_error_ratios", lambda: [])

    analysis = analyzer.analyze_application()

    assert analysis["monitoring_status"] == "incomplete"
    assert analysis["unknown_findings"] == ["availability"]


@pytest.mark.parametrize("job_label", ["fastapi", "sre-aiops-app"])
def test_application_availability_supports_deployment_job_labels(
    monkeypatch,
    job_label,
):
    expected_query = 'min(up{job=~"^(fastapi|sre-aiops-app)$"})'
    queried = []

    def fake_get(_url, *, params, timeout):
        query = params["query"]
        queried.append(query)
        response = Mock()
        response.raise_for_status.return_value = None
        response.json.return_value = {
            "status": "success",
            "data": {
                "result": (
                    [{"metric": {"job": job_label}, "value": [0, "1"]}]
                    if query == expected_query and job_label in query
                    else []
                )
            },
        }
        return response

    monkeypatch.setattr(prometheus_api.requests, "get", fake_get)

    metrics = prometheus_api.get_application_metrics()

    assert queried[0] == expected_query
    assert metrics["availability"] == 1.0


def test_application_availability_is_none_when_no_job_matches(monkeypatch):
    def fake_get(_url, *, params, timeout):
        response = Mock()
        response.raise_for_status.return_value = None
        response.json.return_value = {
            "status": "success",
            "data": {"result": []},
        }
        return response

    monkeypatch.setattr(prometheus_api.requests, "get", fake_get)

    metrics = prometheus_api.get_application_metrics()

    assert metrics["availability"] is None


def test_empty_http_error_rates_use_zero_fallback(monkeypatch):
    expected_queries = {
        (
            'sum(rate(app_requests_total{http_status="500"}[5m])) '
            "or vector(0)"
        ),
        (
            'sum(rate(app_requests_total{http_status=~"5.."}[5m])) '
            "or vector(0)"
        ),
        (
            '(sum(rate(app_requests_total{http_status=~"5.."}[5m])) '
            "or vector(0)) / "
            "clamp_min((sum(rate(app_requests_total[5m])) or vector(0)), "
            "0.001)"
        ),
    }
    queried = []

    def fake_get(_url, *, params, timeout):
        query = params["query"]
        queried.append(query)
        response = Mock()
        response.raise_for_status.return_value = None
        response.json.return_value = {
            "status": "success",
            "data": {
                "result": (
                    [{"value": [0, "0"]}]
                    if query in expected_queries
                    else []
                )
            },
        }
        return response

    monkeypatch.setattr(prometheus_api.requests, "get", fake_get)

    metrics = prometheus_api.get_application_metrics()

    assert expected_queries.issubset(queried)
    assert metrics["http_500_rate"] == 0.0
    assert metrics["http_5xx_rate"] == 0.0
    assert metrics["http_5xx_ratio"] == 0.0
