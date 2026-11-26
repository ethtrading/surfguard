"""Unit tests for the connection supervisor's pure decisions.

These do not touch WireGuard or the GUI. They lock in the two failure modes
that used to leave SurfGuard disconnected: treating a missing tunnel as
healthy, and restarting endpoint recovery at the same address every pass.
"""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

import surfguard


class ClassifyLinkTests(unittest.TestCase):
    def test_missing_interface_is_down_even_if_the_open_internet_works(self) -> None:
        self.assertEqual(
            surfguard.classify_link(
                interface_up=False,
                handshake_age=1,
                handshake_known=True,
                egress_ok=True,
                stale_after=75,
                egress_failures=0,
            ),
            "down",
        )

    def test_fresh_handshake_and_egress_is_up(self) -> None:
        self.assertEqual(
            surfguard.classify_link(
                interface_up=True,
                handshake_age=10,
                handshake_known=True,
                egress_ok=True,
                stale_after=75,
                egress_failures=0,
            ),
            "up",
        )

    def test_stale_handshake_is_not_saved_by_egress(self) -> None:
        # Egress can succeed on a leaked route. A stale handshake still means
        # the tunnel itself is not the thing carrying traffic.
        self.assertEqual(
            surfguard.classify_link(
                interface_up=True,
                handshake_age=200,
                handshake_known=True,
                egress_ok=True,
                stale_after=75,
                egress_failures=0,
            ),
            "stale",
        )

    def test_unknown_handshake_age_is_stale_when_we_can_read_it(self) -> None:
        self.assertEqual(
            surfguard.classify_link(
                interface_up=True,
                handshake_age=None,
                handshake_known=True,
                egress_ok=True,
                stale_after=75,
                egress_failures=0,
            ),
            "stale",
        )

    def test_one_egress_blip_does_not_drop_a_fresh_tunnel(self) -> None:
        self.assertEqual(
            surfguard.classify_link(
                interface_up=True,
                handshake_age=5,
                handshake_known=True,
                egress_ok=False,
                stale_after=75,
                egress_failures=1,
            ),
            "up",
        )

    def test_repeated_egress_failure_is_degraded(self) -> None:
        self.assertEqual(
            surfguard.classify_link(
                interface_up=True,
                handshake_age=5,
                handshake_known=True,
                egress_ok=False,
                stale_after=75,
                egress_failures=2,
            ),
            "degraded",
        )

    def test_windows_without_wg_cli_trusts_interface_plus_egress(self) -> None:
        self.assertEqual(
            surfguard.classify_link(
                interface_up=True,
                handshake_age=None,
                handshake_known=False,
                egress_ok=True,
                stale_after=75,
                egress_failures=0,
            ),
            "up",
        )


class PackagedLayoutTests(unittest.TestCase):
    def test_frozen_data_dir_uses_the_user_who_elevated(self) -> None:
        class Entry:
            pw_dir = "/home/surf"

        # pwd exists only on Unix. A stand-in lets this run on Windows too,
        # which is where the packaged Windows build executes the tests.
        fake_pwd = mock.Mock()
        fake_pwd.getpwuid.return_value = Entry()
        with mock.patch.dict(os.environ, {"PKEXEC_UID": "1000"}, clear=False), \
             mock.patch.dict(sys.modules, {"pwd": fake_pwd}):
            os.environ.pop("SURFGUARD_HOME", None)
            os.environ.pop("SUDO_UID", None)
            with mock.patch.object(surfguard.platform, "system", return_value="Linux"):
                path = surfguard._frozen_data_dir()
        self.assertEqual(path, Path("/home/surf/.local/share/surfguard"))

    def test_packaged_linux_tells_the_user_to_open_the_menu(self) -> None:
        with mock.patch.object(surfguard, "IS_LINUX", True), \
             mock.patch.object(surfguard, "IS_WINDOWS", False), \
             mock.patch.object(surfguard.sys, "frozen", True, create=True):
            text = surfguard._root_required_text()
        self.assertIn("application menu", text)

    def test_source_checkout_still_mentions_sudo(self) -> None:
        with mock.patch.object(surfguard, "IS_LINUX", True), \
             mock.patch.object(surfguard, "IS_WINDOWS", False), \
             mock.patch.object(surfguard.sys, "frozen", False, create=True):
            text = surfguard._root_required_text()
        self.assertIn("sudo", text)

    def test_packaged_windows_asks_the_user_to_approve_the_prompt(self) -> None:
        with mock.patch.object(surfguard, "IS_WINDOWS", True), \
             mock.patch.object(surfguard, "IS_LINUX", False), \
             mock.patch.object(surfguard.sys, "frozen", True, create=True):
            text = surfguard._root_required_text()
        self.assertIn("Yes", text)

    def test_source_windows_still_mentions_the_batch_launcher(self) -> None:
        with mock.patch.object(surfguard, "IS_WINDOWS", True), \
             mock.patch.object(surfguard, "IS_LINUX", False), \
             mock.patch.object(surfguard.sys, "frozen", False, create=True):
            text = surfguard._root_required_text()
        self.assertIn("surfguard.bat", text)


class RetryDelayTests(unittest.TestCase):
    def test_backoff_caps_quickly(self) -> None:
        self.assertEqual(surfguard.retry_delay(1), 2.0)
        self.assertEqual(surfguard.retry_delay(2), 4.0)
        self.assertEqual(surfguard.retry_delay(3), 8.0)
        self.assertEqual(surfguard.retry_delay(4), 15.0)
        self.assertEqual(surfguard.retry_delay(10), 15.0)

    def test_attempt_below_one_is_treated_as_the_first_retry(self) -> None:
        self.assertEqual(surfguard.retry_delay(0), 2.0)


class ProbeWindowTests(unittest.TestCase):
    def test_walks_forward_and_remembers_where_to_resume(self) -> None:
        chosen, cursor = surfguard.probe_window(10, 4)
        self.assertEqual(chosen, [10, 11, 12, 13])
        self.assertEqual(cursor, 14)

    def test_wraps_through_the_subnet(self) -> None:
        chosen, cursor = surfguard.probe_window(254, 4)
        self.assertEqual(chosen, [254, 255, 2, 3])
        self.assertEqual(cursor, 4)

    def test_skip_does_not_stall_the_cursor_on_the_same_address(self) -> None:
        # The address we just failed is skipped, and the next pass must not
        # start on it again. That restart was the "stuck disconnected" bug.
        chosen, cursor = surfguard.probe_window(10, 3, skip=10)
        self.assertEqual(chosen, [11, 12, 13])
        self.assertNotIn(10, chosen)
        self.assertEqual(cursor, 14)

    def test_second_pass_continues_instead_of_restarting(self) -> None:
        first, cursor = surfguard.probe_window(40, 6, skip=40)
        second, _cursor = surfguard.probe_window(cursor, 6, skip=40)
        self.assertEqual(first, [41, 42, 43, 44, 45, 46])
        self.assertEqual(second[0], 47)
        self.assertTrue(set(first).isdisjoint(second))

    def test_empty_count(self) -> None:
        self.assertEqual(surfguard.probe_window(10, 0), ([], 10))


class WindowsTunnelTests(unittest.TestCase):
    def test_running_state_is_the_numeric_service_code(self) -> None:
        output = "        STATE              : 4  RUNNING\n"
        self.assertTrue(surfguard.windows_service_is_running(output))

    def test_stopped_service_is_not_an_up_interface(self) -> None:
        output = "        STATE              : 1  STOPPED\n"
        self.assertFalse(surfguard.windows_service_is_running(output))

    def test_tunnel_names_ignore_service_subkeys(self) -> None:
        output = "\n".join([
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\WireGuardTunnel$jp-tok",
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\WireGuardTunnel$jp-tok\Parameters",
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\WireGuardTunnel$uk-man",
            "End of search: 3 match(es) found.",
        ])
        self.assertEqual(surfguard.windows_tunnel_names(output), ["jp-tok", "uk-man"])

    def test_ping_summary_reads_the_windows_average(self) -> None:
        output = "    Minimum = 10ms, Maximum = 12ms, Average = 11ms"
        self.assertEqual(surfguard._ping_summary_rtt_ms(output), 11.0)

    def test_ping_summary_ignores_an_untranslated_line(self) -> None:
        self.assertIsNone(surfguard._ping_summary_rtt_ms("reply from host"))


if __name__ == "__main__":
    unittest.main()
