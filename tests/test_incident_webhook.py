import asyncio
import importlib.util
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch


INCIDENT_ENGINE_DIR = Path(__file__).resolve().parents[1] / "incident-engine"
sys.path.insert(0, str(INCIDENT_ENGINE_DIR))

main_spec = importlib.util.spec_from_file_location(
    "incident_engine_main", INCIDENT_ENGINE_DIR / "main.py"
)
if main_spec is None or main_spec.loader is None:
    raise ImportError("Could not load incident-engine/main.py")

incident_main = importlib.util.module_from_spec(main_spec)
main_spec.loader.exec_module(incident_main)


def complete_analysis():
    return {
        "monitoring_status": "complete",
        "overall_severity": "critical",
    }


def incomplete_analysis():
    return {
        "monitoring_status": "incomplete",
        "overall_severity": "unknown",
    }


def successful_ai_report():
    return {
        "incident_summary": "Investigation summary",
        "observed_evidence": ["Monitoring evidence"],
        "root_cause_hypotheses": [],
        "recommended_actions": ["Review application logs"],
        "confirmed_root_cause": None,
    }


def investigation_json(ai_report=None, monitoring=None):
    return json.dumps({
        "monitoring_analysis": (
            monitoring
            if monitoring is not None
            else {"monitoring_status": "complete"}
        ),
        "ai_investigation": (
            ai_report
            if ai_report is not None
            else {
                "incident_summary": "Investigation summary",
                "observed_evidence": [
                    "Prometheus reports the service is available."
                ],
                "root_cause_hypotheses": [
                    {
                        "hypothesis": "A downstream dependency may be slow.",
                        "supporting_evidence": ["P95 latency is elevated."],
                        "missing_evidence": [
                            "Dependency-specific latency data."
                        ],
                        "confidence": "medium",
                    }
                ],
                "recommended_actions": [
                    "Inspect dependency latency metrics."
                ],
                "confirmed_root_cause": None,
            }
        ),
    })


def webhook_payload(status="firing", starts_at="2026-11-25T10:00:00Z"):
    return {
        "alerts": [
            {
                "status": status,
                "fingerprint": "test-fingerprint",
                "startsAt": starts_at,
                "labels": {
                    "alertname": "TestAlert",
                    "severity": "critical",
                },
                "annotations": {
                    "summary": "Test incident",
                    "description": "Webhook test",
                },
            }
        ]
    }


class IncidentWebhookTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "incidents.db"
        self.db_path_patch = patch.object(incident_main, "DB_PATH", self.db_path)
        self.db_path_patch.start()
        incident_main.initialize_database()

    def tearDown(self):
        self.db_path_patch.stop()
        self.temp_dir.cleanup()

    def receive(self, payload):
        return asyncio.run(incident_main.receive_alert(payload))

    def stored_incident(self):
        with incident_main.get_db_connection() as connection:
            row = connection.execute(
                "SELECT * FROM incidents WHERE fingerprint = ?",
                ("test-fingerprint",),
            ).fetchone()
        return dict(row)

    def test_concurrent_firing_notifications_share_one_investigation(self):
        ai_started = threading.Event()
        ai_resumed = threading.Event()

        def wait_for_ai(_):
            ai_started.set()
            if not ai_resumed.wait(timeout=2):
                raise TimeoutError("Duplicate webhook blocked the event loop")
            return successful_ai_report()

        async def receive_concurrently():
            first_request = asyncio.create_task(
                incident_main.receive_alert(webhook_payload())
            )
            try:
                self.assertTrue(
                    await asyncio.to_thread(ai_started.wait, timeout=2)
                )
                duplicate_response = await asyncio.wait_for(
                    incident_main.receive_alert(webhook_payload()),
                    timeout=2,
                )
            finally:
                ai_resumed.set()

            first_response = await first_request
            return first_response, duplicate_response

        with (
            patch.object(
                incident_main,
                "analyze_application",
                return_value=complete_analysis(),
            ) as analyze,
            patch.object(
                incident_main,
                "investigate_incident",
                side_effect=wait_for_ai,
            ) as investigate,
        ):
            first_response, duplicate_response = asyncio.run(
                receive_concurrently()
            )

        self.assertEqual(analyze.call_count, 1)
        self.assertEqual(investigate.call_count, 1)
        self.assertEqual(first_response["incident_count"], 1)
        self.assertEqual(duplicate_response["incident_count"], 1)
        stored = self.stored_incident()
        self.assertEqual(
            json.loads(stored["investigation_json"])["ai_investigation"],
            successful_ai_report(),
        )
        with incident_main.get_db_connection() as connection:
            claim_count = connection.execute(
                "SELECT COUNT(*) FROM investigation_claims"
            ).fetchone()[0]
        self.assertEqual(claim_count, 0)

    def test_investigation_claims_are_episode_scoped_and_expired_claims_recover(
        self,
    ):
        first_episode = incident_main.acquire_investigation_claim(
            "test-fingerprint",
            "2026-11-25T10:00:00Z",
        )
        self.assertIsNotNone(first_episode)
        self.assertIsNone(
            incident_main.acquire_investigation_claim(
                "test-fingerprint",
                "2026-11-25T10:00:00Z",
            )
        )

        second_episode = incident_main.acquire_investigation_claim(
            "test-fingerprint",
            "2026-11-25T11:00:00Z",
        )
        self.assertIsNotNone(second_episode)

        with incident_main.get_db_connection() as connection:
            connection.execute(
                """
                UPDATE investigation_claims
                SET lease_expires_at = ?
                WHERE fingerprint = ? AND starts_at = ?
                """,
                (
                    incident_main.time.time() - 1,
                    "test-fingerprint",
                    "2026-11-25T10:00:00Z",
                ),
            )

        recovered_claim = incident_main.acquire_investigation_claim(
            "test-fingerprint",
            "2026-11-25T10:00:00Z",
        )
        self.assertIsNotNone(recovered_claim)
        self.assertNotEqual(first_episode, recovered_claim)
        self.assertFalse(
            incident_main.renew_investigation_claim(
                "test-fingerprint",
                "2026-11-25T10:00:00Z",
                first_episode,
            )
        )
        incident_main.release_investigation_claim(
            "test-fingerprint",
            "2026-11-25T10:00:00Z",
            first_episode,
        )
        with incident_main.get_db_connection() as connection:
            current_claim = connection.execute(
                """
                SELECT claim_token
                FROM investigation_claims
                WHERE fingerprint = ? AND starts_at = ?
                """,
                ("test-fingerprint", "2026-11-25T10:00:00Z"),
            ).fetchone()
        self.assertEqual(current_claim["claim_token"], recovered_claim)
        self.assertTrue(
            incident_main.renew_investigation_claim(
                "test-fingerprint",
                "2026-11-25T10:00:00Z",
                recovered_claim,
            )
        )

        incident_main.release_investigation_claim(
            "test-fingerprint",
            "2026-11-25T10:00:00Z",
            recovered_claim,
        )
        incident_main.release_investigation_claim(
            "test-fingerprint",
            "2026-11-25T11:00:00Z",
            second_episode,
        )

    def test_timezone_equivalent_starts_at_values_share_claim_identity(self):
        offset_starts_at = "2026-11-25T10:00:00.123456789-05:00"
        utc_starts_at = "2026-11-25T15:00:00.123456789Z"

        self.assertEqual(
            incident_main.canonical_claim_starts_at(offset_starts_at),
            incident_main.canonical_claim_starts_at(utc_starts_at),
        )
        claim_token = incident_main.acquire_investigation_claim(
            "test-fingerprint",
            offset_starts_at,
        )
        duplicate_claim = incident_main.acquire_investigation_claim(
            "test-fingerprint",
            utc_starts_at,
        )

        self.assertIsNotNone(claim_token)
        self.assertIsNone(duplicate_claim)
        incident_main.release_investigation_claim(
            "test-fingerprint",
            utc_starts_at,
            claim_token,
        )

    def test_submicrosecond_timestamps_remain_distinct(self):
        earlier_starts_at = "2026-11-25T15:00:00.1234561Z"
        later_starts_at = "2026-11-25T15:00:00.1234569Z"

        self.assertEqual(
            incident_main.compare_episode_timestamps(
                earlier_starts_at,
                later_starts_at,
            ),
            -1,
        )
        self.assertNotEqual(
            incident_main.canonical_claim_starts_at(earlier_starts_at),
            incident_main.canonical_claim_starts_at(later_starts_at),
        )
        earlier_claim = incident_main.acquire_investigation_claim(
            "test-fingerprint",
            earlier_starts_at,
        )
        later_claim = incident_main.acquire_investigation_claim(
            "test-fingerprint",
            later_starts_at,
        )

        self.assertIsNotNone(earlier_claim)
        self.assertIsNotNone(later_claim)
        incident_main.release_investigation_claim(
            "test-fingerprint",
            earlier_starts_at,
            earlier_claim,
        )
        incident_main.release_investigation_claim(
            "test-fingerprint",
            later_starts_at,
            later_claim,
        )

    def test_timezone_equivalent_notification_reuses_investigation(self):
        offset_starts_at = "2026-11-25T10:00:00-05:00"
        utc_starts_at = "2026-11-25T15:00:00Z"
        with (
            patch.object(
                incident_main,
                "analyze_application",
                return_value=complete_analysis(),
            ) as analyze,
            patch.object(
                incident_main,
                "investigate_incident",
                return_value=successful_ai_report(),
            ) as investigate,
        ):
            self.receive(webhook_payload(starts_at=offset_starts_at))
            response = self.receive(webhook_payload(starts_at=utc_starts_at))

        self.assertEqual(analyze.call_count, 1)
        self.assertEqual(investigate.call_count, 1)
        self.assertEqual(response["incidents"][0]["starts_at"], utc_starts_at)
        stored = self.stored_incident()
        self.assertEqual(stored["starts_at"], utc_starts_at)
        self.assertEqual(
            json.loads(stored["investigation_json"])["alert_starts_at"],
            offset_starts_at,
        )

    def test_episode_timestamps_compare_aware_instants_and_reject_malformed(
        self,
    ):
        self.assertEqual(
            incident_main.compare_episode_timestamps(
                "2026-11-25T10:00:00-05:00",
                "2026-11-25T15:00:00Z",
            ),
            0,
        )
        self.assertEqual(
            incident_main.compare_episode_timestamps(
                "20261125T100000,123456789-0500",
                "2026-11-25T15:00:00.123456789Z",
            ),
            0,
        )
        self.assertEqual(
            incident_main.compare_episode_timestamps(
                "2026-11-25T09:30:00-05:00",
                "2026-11-25T15:00:00Z",
            ),
            -1,
        )
        self.assertEqual(
            incident_main.compare_episode_timestamps(
                "2026-11-25T17:00:00+01:00",
                "2026-11-25T15:00:00Z",
            ),
            1,
        )
        self.assertIsNone(
            incident_main.compare_episode_timestamps(
                "not-an-iso-timestamp",
                "2026-11-25T15:00:00Z",
            )
        )
        self.assertIsNone(
            incident_main.compare_episode_timestamps(
                "not-an-iso-timestamp",
                "not-an-iso-timestamp",
            )
        )
        self.assertIsNone(
            incident_main.compare_episode_timestamps(
                "2026-11-25T16:00:00",
                "2026-11-25T15:00:00Z",
            )
        )

    def test_cancellation_during_heartbeat_renewal_releases_owned_claim(self):
        starts_at = "2026-11-25T10:00:00Z"
        claim_token = incident_main.acquire_investigation_claim(
            "test-fingerprint",
            starts_at,
        )
        self.assertIsNotNone(claim_token)
        renewal_started = threading.Event()
        renewal_resumed = threading.Event()

        def blocked_renewal(fingerprint, renew_starts_at, renew_claim_token):
            self.assertEqual(fingerprint, "test-fingerprint")
            self.assertEqual(renew_starts_at, starts_at)
            self.assertEqual(renew_claim_token, claim_token)
            renewal_started.set()
            if not renewal_resumed.wait(timeout=2):
                raise TimeoutError("Test did not resume claim renewal")
            return True

        async def cancel_cleanup():
            stop_event = asyncio.Event()
            lost_event = asyncio.Event()
            with (
                patch.object(
                    incident_main,
                    "renew_investigation_claim",
                    side_effect=blocked_renewal,
                ),
                patch.object(
                    incident_main,
                    "INVESTIGATION_CLAIM_RENEW_INTERVAL_SECONDS",
                    0.01,
                ),
            ):
                heartbeat = asyncio.create_task(
                    incident_main.maintain_investigation_claim(
                        "test-fingerprint",
                        starts_at,
                        claim_token,
                        stop_event,
                        lost_event,
                    )
                )
                try:
                    self.assertTrue(
                        await asyncio.to_thread(
                            renewal_started.wait,
                            timeout=2,
                        )
                    )
                    cleanup = asyncio.create_task(
                        incident_main.release_investigation_claim_after_heartbeat(
                            "test-fingerprint",
                            starts_at,
                            claim_token,
                            stop_event,
                            heartbeat,
                        )
                    )
                    await asyncio.sleep(0)
                    current_task = asyncio.current_task()
                    if current_task is None:
                        raise RuntimeError("Test is not running in an asyncio task")
                    current_task.cancel()
                    renewal_resumed.set()

                    with self.assertRaises(asyncio.CancelledError):
                        await incident_main.await_task_shielded(cleanup)
                    self.assertTrue(cleanup.done())
                finally:
                    renewal_resumed.set()
                    stop_event.set()
                    if not heartbeat.done():
                        await heartbeat

                self.assertTrue(heartbeat.done())
                self.assertFalse(lost_event.is_set())

        asyncio.run(cancel_cleanup())
        with incident_main.get_db_connection() as connection:
            remaining_claim = connection.execute(
                """
                SELECT claim_token
                FROM investigation_claims
                WHERE fingerprint = ? AND starts_at = ?
                """,
                (
                    "test-fingerprint",
                    incident_main.canonical_claim_starts_at(starts_at),
                ),
            ).fetchone()
        self.assertIsNone(remaining_claim)

    def test_active_investigation_claim_lease_is_renewed(self):
        claim_token = incident_main.acquire_investigation_claim(
            "test-fingerprint",
            "2026-11-25T10:00:00Z",
        )
        self.assertIsNotNone(claim_token)
        with incident_main.get_db_connection() as connection:
            initial_expiry = connection.execute(
                """
                SELECT lease_expires_at
                FROM investigation_claims
                WHERE fingerprint = ? AND starts_at = ?
                """,
                ("test-fingerprint", "2026-11-25T10:00:00Z"),
            ).fetchone()[0]

        async def renew_briefly():
            stop_event = asyncio.Event()
            lost_event = asyncio.Event()
            with patch.object(
                incident_main,
                "INVESTIGATION_CLAIM_RENEW_INTERVAL_SECONDS",
                0.01,
            ):
                heartbeat = asyncio.create_task(
                    incident_main.maintain_investigation_claim(
                        "test-fingerprint",
                        "2026-11-25T10:00:00Z",
                        claim_token,
                        stop_event,
                        lost_event,
                    )
                )
                await asyncio.sleep(0.05)
                stop_event.set()
                await heartbeat
            return lost_event.is_set()

        self.assertFalse(asyncio.run(renew_briefly()))

        with incident_main.get_db_connection() as connection:
            renewed_expiry = connection.execute(
                """
                SELECT lease_expires_at
                FROM investigation_claims
                WHERE fingerprint = ? AND starts_at = ?
                """,
                ("test-fingerprint", "2026-11-25T10:00:00Z"),
            ).fetchone()[0]

        self.assertGreater(renewed_expiry, initial_expiry)
        incident_main.release_investigation_claim(
            "test-fingerprint",
            "2026-11-25T10:00:00Z",
            claim_token,
        )

    def test_older_episode_finishing_late_cannot_overwrite_newer_episode(self):
        older_starts_at = "2026-11-25T10:00:00-05:00"
        newer_starts_at = "2026-11-25T16:00:00Z"
        older_ai_started = threading.Event()
        allow_older_ai_to_finish = threading.Event()
        invocation_lock = threading.Lock()
        invocation_count = 0
        older_report = successful_ai_report()
        older_report["incident_summary"] = "Older episode investigation"
        newer_report = successful_ai_report()
        newer_report["incident_summary"] = "Newer episode investigation"

        def investigate_in_reverse_order(incident_data):
            self.assertEqual(incident_data["alert_name"], "TestAlert")
            nonlocal invocation_count
            with invocation_lock:
                invocation_count += 1
                invocation = invocation_count

            if invocation == 1:
                older_ai_started.set()
                if not allow_older_ai_to_finish.wait(timeout=2):
                    raise TimeoutError("Older investigation was not released")
                return older_report
            return newer_report

        async def receive_episodes():
            older_task = asyncio.create_task(
                incident_main.receive_alert(
                    webhook_payload(starts_at=older_starts_at)
                )
            )
            try:
                self.assertTrue(
                    await asyncio.to_thread(older_ai_started.wait, timeout=2)
                )
                newer_response = await incident_main.receive_alert(
                    webhook_payload(starts_at=newer_starts_at)
                )
            finally:
                allow_older_ai_to_finish.set()

            older_response = await older_task
            stale_response = await incident_main.receive_alert(
                webhook_payload(starts_at=older_starts_at)
            )
            return older_response, newer_response, stale_response

        with (
            patch.object(
                incident_main,
                "analyze_application",
                return_value=complete_analysis(),
            ) as analyze,
            patch.object(
                incident_main,
                "investigate_incident",
                side_effect=investigate_in_reverse_order,
            ) as investigate,
        ):
            older_response, newer_response, stale_response = asyncio.run(
                receive_episodes()
            )

        self.assertEqual(analyze.call_count, 2)
        self.assertEqual(investigate.call_count, 2)
        self.assertEqual(older_response["incident_count"], 1)
        self.assertEqual(newer_response["incident_count"], 1)
        self.assertEqual(stale_response["incident_count"], 1)

        stored = self.stored_incident()
        self.assertEqual(stored["starts_at"], newer_starts_at)
        investigation = json.loads(stored["investigation_json"])
        self.assertEqual(
            investigation["alert_starts_at"],
            newer_starts_at,
        )
        self.assertEqual(
            investigation["ai_investigation"]["incident_summary"],
            "Newer episode investigation",
        )
        with incident_main.get_db_connection() as connection:
            claim_count = connection.execute(
                "SELECT COUNT(*) FROM investigation_claims"
            ).fetchone()[0]
        self.assertEqual(claim_count, 0)

    def test_incomparable_timestamp_does_not_replace_existing_episode(self):
        malformed_starts_at = "not-an-iso-timestamp"
        with (
            patch.object(
                incident_main,
                "analyze_application",
                return_value=complete_analysis(),
            ) as analyze,
            patch.object(
                incident_main,
                "investigate_incident",
                return_value=successful_ai_report(),
            ) as investigate,
        ):
            self.receive(webhook_payload())
            original = self.stored_incident()
            response = self.receive(
                webhook_payload(starts_at=malformed_starts_at)
            )

        self.assertEqual(analyze.call_count, 1)
        self.assertEqual(investigate.call_count, 1)
        self.assertEqual(response["incident_count"], 1)
        self.assertEqual(
            response["incidents"][0]["starts_at"],
            malformed_starts_at,
        )
        stored = self.stored_incident()
        self.assertEqual(stored["starts_at"], original["starts_at"])
        self.assertEqual(
            stored["investigation_json"],
            original["investigation_json"],
        )

    def test_blocking_investigation_work_is_offloaded_and_persisted(self):
        analysis_started = threading.Event()
        analysis_resumed = threading.Event()
        analysis_timed_out = threading.Event()
        ai_started = threading.Event()
        ai_resumed = threading.Event()
        ai_timed_out = threading.Event()

        def wait_for_health(started, resumed, timed_out, result):
            started.set()
            if not resumed.wait(timeout=2):
                timed_out.set()
                raise TimeoutError("Health endpoint was not serviced")
            return result

        async def verify_health_remains_available(
            started,
            resumed,
            timed_out,
        ):
            try:
                self.assertTrue(await asyncio.to_thread(started.wait, timeout=2))
                health = await incident_main.health()
                self.assertEqual(health["status"], "healthy")
                self.assertFalse(timed_out.is_set())
            finally:
                resumed.set()

        async def receive_with_health_checks():
            webhook_task = asyncio.create_task(
                incident_main.receive_alert(webhook_payload())
            )
            try:
                await verify_health_remains_available(
                    analysis_started,
                    analysis_resumed,
                    analysis_timed_out,
                )
                await verify_health_remains_available(
                    ai_started,
                    ai_resumed,
                    ai_timed_out,
                )
                return await webhook_task
            finally:
                analysis_resumed.set()
                ai_resumed.set()
                if not webhook_task.done():
                    await webhook_task

        with (
            patch.object(
                incident_main,
                "analyze_application",
                side_effect=lambda: wait_for_health(
                    analysis_started,
                    analysis_resumed,
                    analysis_timed_out,
                    complete_analysis(),
                ),
            ) as analyze,
            patch.object(
                incident_main,
                "investigate_incident",
                side_effect=lambda incident_data: wait_for_health(
                    ai_started,
                    ai_resumed,
                    ai_timed_out,
                    successful_ai_report(),
                ),
            ) as investigate,
        ):
            response = asyncio.run(receive_with_health_checks())

        self.assertEqual(analyze.call_count, 1)
        self.assertEqual(investigate.call_count, 1)
        self.assertEqual(response["incidents"][0]["status"], "firing")

        stored = self.stored_incident()
        self.assertEqual(stored["status"], "firing")
        investigation = json.loads(stored["investigation_json"])
        self.assertEqual(
            investigation["monitoring_analysis"],
            complete_analysis(),
        )
        self.assertEqual(
            investigation["ai_investigation"],
            successful_ai_report(),
        )

    def test_repeated_firing_skips_analysis_and_ai_after_success(self):
        with (
            patch.object(
                incident_main, "analyze_application", return_value=complete_analysis()
            ) as analyze,
            patch.object(
                incident_main, "investigate_incident", return_value=successful_ai_report()
            ) as investigate,
        ):
            first_response = self.receive(webhook_payload())
            original = self.stored_incident()
            repeated_response = self.receive(webhook_payload())
            updated = self.stored_incident()

        self.assertEqual(analyze.call_count, 1)
        self.assertEqual(investigate.call_count, 1)
        self.assertEqual(
            updated["first_received_at"], original["first_received_at"]
        )
        self.assertEqual(
            json.loads(updated["investigation_json"]),
            json.loads(original["investigation_json"]),
        )
        self.assertEqual(
            repeated_response["incidents"][0]["first_received_at"],
            first_response["incidents"][0]["first_received_at"],
        )

    def test_incomplete_analysis_is_retried_and_ai_waits_for_complete_evidence(self):
        with (
            patch.object(
                incident_main,
                "analyze_application",
                side_effect=[incomplete_analysis(), complete_analysis()],
            ) as analyze,
            patch.object(
                incident_main, "investigate_incident", return_value=successful_ai_report()
            ) as investigate,
        ):
            self.receive(webhook_payload())
            first_investigation = json.loads(
                self.stored_incident()["investigation_json"]
            )
            self.receive(webhook_payload())
            final_investigation = json.loads(
                self.stored_incident()["investigation_json"]
            )

        self.assertEqual(analyze.call_count, 2)
        self.assertEqual(investigate.call_count, 1)
        self.assertEqual(
            first_investigation["monitoring_analysis"]["monitoring_status"],
            "incomplete",
        )
        self.assertEqual(
            final_investigation["monitoring_analysis"]["monitoring_status"],
            "complete",
        )

    def test_new_episode_does_not_reuse_prior_episode_investigation(self):
        with (
            patch.object(
                incident_main,
                "analyze_application",
                side_effect=[complete_analysis(), incomplete_analysis(), complete_analysis()],
            ) as analyze,
            patch.object(
                incident_main,
                "investigate_incident",
                return_value=successful_ai_report(),
            ) as investigate,
        ):
            self.receive(webhook_payload())
            old_investigation = json.loads(
                self.stored_incident()["investigation_json"]
            )

            new_episode = webhook_payload(starts_at="2026-11-25T11:00:00Z")
            self.receive(new_episode)
            after_incomplete = json.loads(
                self.stored_incident()["investigation_json"]
            )

            self.receive(new_episode)
            after_retry = json.loads(
                self.stored_incident()["investigation_json"]
            )

        self.assertEqual(analyze.call_count, 3)
        self.assertEqual(investigate.call_count, 2)
        self.assertEqual(
            after_incomplete["monitoring_analysis"],
            old_investigation["monitoring_analysis"],
        )
        self.assertEqual(
            after_incomplete["alert_starts_at"], "2026-11-25T10:00:00Z"
        )
        self.assertEqual(
            after_retry["monitoring_analysis"]["monitoring_status"],
            "complete",
        )

    def test_ai_failure_in_new_episode_preserves_previous_success(self):
        with (
            patch.object(
                incident_main, "analyze_application", return_value=complete_analysis()
            ) as analyze,
            patch.object(
                incident_main,
                "investigate_incident",
                side_effect=[successful_ai_report(), RuntimeError("model unavailable"),
                             successful_ai_report()],
            ) as investigate,
        ):
            self.receive(webhook_payload())
            original = json.loads(self.stored_incident()["investigation_json"])

            new_episode = webhook_payload(starts_at="2026-11-25T11:00:00Z")
            self.receive(new_episode)
            after_failure = json.loads(
                self.stored_incident()["investigation_json"]
            )

            self.receive(new_episode)
            after_retry = json.loads(
                self.stored_incident()["investigation_json"]
            )

        self.assertEqual(analyze.call_count, 3)
        self.assertEqual(investigate.call_count, 3)
        self.assertEqual(after_failure, original)
        self.assertEqual(after_retry["alert_starts_at"], "2026-11-25T11:00:00Z")

    def test_resolved_notification_preserves_investigation(self):
        with (
            patch.object(
                incident_main, "analyze_application", return_value=complete_analysis()
            ) as analyze,
            patch.object(
                incident_main, "investigate_incident", return_value=successful_ai_report()
            ) as investigate,
        ):
            self.receive(webhook_payload())
            original = self.stored_incident()
            self.receive(webhook_payload(status="resolved"))
            resolved = self.stored_incident()

        self.assertEqual(analyze.call_count, 1)
        self.assertEqual(investigate.call_count, 1)
        self.assertEqual(
            resolved["investigation_json"], original["investigation_json"]
        )
        self.assertEqual(resolved["status"], "resolved")
        self.assertEqual(resolved["resolved_at"], resolved["last_received_at"])


class InvestigationValidationTests(unittest.TestCase):
    def test_accepts_complete_investigation_with_optional_success_status(self):
        report = json.loads(investigation_json())
        self.assertTrue(
            incident_main.is_successful_complete_investigation(json.dumps(report))
        )

        report["ai_investigation"]["status"] = "success"
        self.assertTrue(
            incident_main.is_successful_complete_investigation(json.dumps(report))
        )

    def test_accepts_null_confirmed_root_cause(self):
        self.assertTrue(
            incident_main.is_successful_complete_investigation(
                investigation_json()
            )
        )

    def test_accepts_empty_root_cause_hypotheses_list(self):
        report = json.loads(investigation_json())
        report["ai_investigation"]["root_cause_hypotheses"] = []

        self.assertTrue(
            incident_main.is_successful_complete_investigation(json.dumps(report))
        )

    def test_rejects_blank_confirmed_root_cause(self):
        report = json.loads(investigation_json())
        report["ai_investigation"]["confirmed_root_cause"] = "  "

        self.assertFalse(
            incident_main.is_successful_complete_investigation(json.dumps(report))
        )

    def test_rejects_hypothesis_with_empty_missing_evidence(self):
        report = json.loads(investigation_json())
        report["ai_investigation"]["root_cause_hypotheses"][0][
            "missing_evidence"
        ] = []

        self.assertFalse(
            incident_main.is_successful_complete_investigation(json.dumps(report))
        )

    def test_rejects_missing_required_ai_fields(self):
        required_fields = {
            "incident_summary",
            "observed_evidence",
            "root_cause_hypotheses",
            "recommended_actions",
            "confirmed_root_cause",
        }

        for field in required_fields:
            with self.subTest(field=field):
                report = json.loads(investigation_json())
                del report["ai_investigation"][field]
                self.assertFalse(
                    incident_main.is_successful_complete_investigation(
                        json.dumps(report)
                    )
                )

    def test_rejects_empty_incident_summary(self):
        for summary in ("", "  ", None, 42):
            with self.subTest(summary=summary):
                report = json.loads(investigation_json())
                report["ai_investigation"]["incident_summary"] = summary
                self.assertFalse(
                    incident_main.is_successful_complete_investigation(
                        json.dumps(report)
                    )
                )

    def test_rejects_empty_or_malformed_observed_evidence(self):
        for evidence in ([], [""], ["  "], ["valid evidence", 42], "evidence"):
            with self.subTest(evidence=evidence):
                report = json.loads(investigation_json())
                report["ai_investigation"]["observed_evidence"] = evidence
                self.assertFalse(
                    incident_main.is_successful_complete_investigation(
                        json.dumps(report)
                    )
                )

    def test_rejects_incorrect_field_types_and_malformed_hypotheses(self):
        invalid_values = {
            "incident_summary": ["summary"],
            "observed_evidence": None,
            "root_cause_hypotheses": "not a list",
            "recommended_actions": [],
            "confirmed_root_cause": 7,
        }

        for field, value in invalid_values.items():
            with self.subTest(field=field):
                report = json.loads(investigation_json())
                report["ai_investigation"][field] = value
                self.assertFalse(
                    incident_main.is_successful_complete_investigation(
                        json.dumps(report)
                    )
                )

        for hypothesis in (
            "not an object",
            {"hypothesis": "Missing required fields"},
            {
                "hypothesis": "Missing confidence.",
                "supporting_evidence": ["Evidence."],
                "missing_evidence": ["More evidence."],
                "confidence": "certain",
            },
            {
                "hypothesis": "Empty support.",
                "supporting_evidence": [""],
                "missing_evidence": ["More evidence."],
                "confidence": "low",
            },
        ):
            with self.subTest(hypothesis=hypothesis):
                report = json.loads(investigation_json())
                report["ai_investigation"]["root_cause_hypotheses"] = [
                    hypothesis
                ]
                self.assertFalse(
                    incident_main.is_successful_complete_investigation(
                        json.dumps(report)
                    )
                )

    def test_rejects_invalid_ai_statuses(self):
        for status in ("failed", "skipped", "complete", "", None):
            with self.subTest(status=status):
                report = json.loads(investigation_json())
                report["ai_investigation"]["status"] = status
                self.assertFalse(
                    incident_main.is_successful_complete_investigation(
                        json.dumps(report)
                    )
                )

    def test_rejects_malformed_json_and_non_object_json(self):
        for raw in ("{not-json", "[]", "null", 42, b"\xff"):
            with self.subTest(raw=raw):
                self.assertFalse(
                    incident_main.is_successful_complete_investigation(raw)
                )

    def test_rejects_incomplete_monitoring_analysis(self):
        for monitoring in (
            {"monitoring_status": "incomplete"},
            {"monitoring_status": "Complete"},
            [],
        ):
            with self.subTest(monitoring=monitoring):
                self.assertFalse(
                    incident_main.is_successful_complete_investigation(
                        investigation_json(monitoring=monitoring)
                    )
                )

    def test_rejects_failed_or_skipped_ai_reports(self):
        for status in ("failed", "skipped"):
            with self.subTest(status=status):
                report = json.loads(investigation_json())
                report["ai_investigation"] = {
                    "status": status,
                    "error": "Investigation unavailable",
                }
                self.assertFalse(
                    incident_main.is_successful_complete_investigation(
                        json.dumps(report)
                    )
                )


if __name__ == "__main__":
    unittest.main()
