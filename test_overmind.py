import base64
import http.client
import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from overmind import (
    CommandResult,
    Config,
    OvermindApp,
    OvermindServer,
    StackManager,
    load_config_for_startup,
)

ROOT = Path(__file__).resolve().parent


class FakeRunner:
    def __init__(self, handler=None):
        self.handler = handler
        self.calls = []

    def run(self, args, timeout=30):
        self.calls.append(list(args))
        if self.handler is not None:
            return self.handler(list(args))
        return CommandResult(0, "", "")


class OvermindTests(unittest.TestCase):
    def make_config(self, root, groups=None):
        return Config(
            path=root / "config.json",
            allowed_ips=["127.0.0.1"],
            exclusive_groups=groups or [],
        )

    def test_scan_caches_unchanged_compose_files(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            root = Path(temporary)
            stacks = root / "stacks"
            stacks.mkdir()
            compose = stacks / "docker-compose-demo.yaml"
            compose.write_text(
                "services:\n  web:\n    image: nginx\n  worker:\n    image: worker\n",
                encoding="utf-8",
            )
            (stacks / "ignored.yaml").write_text("services: {}\n", encoding="utf-8")

            def handler(args):
                if "config" in args:
                    return CommandResult(0, "web\nworker\n", "")
                if "ps" in args:
                    return CommandResult(0, "[]", "")
                return CommandResult(0, "", "")

            runner = FakeRunner(handler)
            manager = StackManager(stacks, self.make_config(root), runner)
            first = manager.snapshot()
            manager.snapshot()
            config_calls = [call for call in runner.calls if "config" in call]
            self.assertEqual(len(config_calls), 1)
            self.assertEqual(first[0]["name"], "demo")
            self.assertEqual(first[0]["services"], ["web", "worker"])
            stat = compose.stat()
            compose.write_text(
                "services:\n  web:\n    image: nginx\n  worker:\n    image: worker\n  extra:\n    image: extra\n",
                encoding="utf-8",
            )
            updated = compose.stat()
            os.utime(compose, ns=(updated.st_atime_ns, stat.st_mtime_ns + 1000000))
            manager.snapshot()
            config_calls = [call for call in runner.calls if "config" in call]
            self.assertEqual(len(config_calls), 2)

    def test_yaml_service_fallback_ignores_nested_keys(self):
        raw = (
            "services:\n"
            "  web:\n"
            "    image: nginx\n"
            "    environment:\n"
            "      NESTED: value\n"
            "  worker:\n"
            "    image: worker\n"
            "volumes:\n"
            "  data:\n"
        )
        self.assertEqual(StackManager._services_from_yaml(raw), ["web", "worker"])

    def test_status_aggregation(self):
        healthy = [{"State": "running", "Health": "healthy"}]
        unhealthy = [{"State": "running", "Health": "unhealthy"}]
        starting = [{"State": "running", "Health": "starting"}]
        stopped = [{"State": "exited", "Health": ""}]
        self.assertEqual(StackManager._aggregate_status(healthy)[0], "healthy")
        self.assertEqual(StackManager._aggregate_status(unhealthy)[0], "unhealthy")
        self.assertEqual(StackManager._aggregate_status(starting)[0], "starting")
        self.assertEqual(StackManager._aggregate_status(stopped)[0], "stopped")

    def test_start_stops_exclusive_stack_before_starting(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            root = Path(temporary)
            stacks = root / "stacks"
            stacks.mkdir()
            for name in ("one", "two"):
                (stacks / ("docker-compose-%s.yaml" % name)).write_text(
                    "services:\n  web:\n    image: nginx\n", encoding="utf-8"
                )

            def handler(args):
                if "config" in args:
                    return CommandResult(0, "web\n", "")
                if "ps" in args:
                    project = args[args.index("-p") + 1]
                    if project == "two":
                        output = json.dumps([{"State": "running", "Health": "healthy"}])
                        return CommandResult(0, output, "")
                    return CommandResult(0, "[]", "")
                return CommandResult(0, "", "")

            runner = FakeRunner(handler)
            manager = StackManager(
                stacks, self.make_config(root, [["one", "two"]]), runner
            )
            manager.snapshot()
            runner.calls.clear()
            manager.perform_action("one", "start")
            actions = [call for call in runner.calls if "up" in call or "stop" in call]
            self.assertEqual(len(actions), 2)
            self.assertIn("stop", actions[0])
            self.assertEqual(actions[0][actions[0].index("-p") + 1], "two")
            self.assertIn("up", actions[1])
            self.assertEqual(actions[1][actions[1].index("-p") + 1], "one")

    def test_config_save_and_ip_whitelist(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            root = Path(temporary)
            config = self.make_config(root)
            config.admin_password = "secret"
            config.save()
            loaded = Config.load(root / "config.json")
            self.assertEqual(loaded.admin_password, "secret")
            self.assertTrue(loaded.ip_allowed("127.0.0.1"))
            self.assertFalse(loaded.ip_allowed("192.0.2.10"))

    def test_missing_config_generates_defaults_and_stops_startup(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            root = Path(temporary)
            output = io.StringIO()
            with redirect_stdout(output):
                config, status = load_config_for_startup(root)
            self.assertIsNone(config)
            self.assertEqual(status, 0)
            self.assertIn("Default config.json generated", output.getvalue())
            self.assertIn("restart", output.getvalue())
            loaded = Config.load(root / "config.json")
            self.assertEqual(loaded.port, 8080)
            self.assertEqual(loaded.allowed_ips, ["127.0.0.1", "::1"])
            self.assertEqual(loaded.admin_password, "")
            self.assertEqual(loaded.exclusive_groups, [])

    def test_empty_password_prevents_startup(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            root = Path(temporary)
            self.make_config(root).save()
            output = io.StringIO()
            with redirect_stdout(output):
                config, status = load_config_for_startup(root)
            self.assertIsNone(config)
            self.assertEqual(status, 1)
            self.assertIn("admin_password is empty", output.getvalue())

    def test_nonempty_password_allows_startup_configuration(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            root = Path(temporary)
            config = self.make_config(root)
            config.admin_password = "secret"
            config.save()
            loaded, status = load_config_for_startup(root)
            self.assertEqual(status, 0)
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.admin_password, "secret")

    def test_http_requires_authentication_for_ui_and_state(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            root = Path(temporary)
            config = self.make_config(root)
            config.admin_password = "secret"

            def handler(args):
                if args[:2] == ["docker", "version"]:
                    return CommandResult(0, "28.1.1", "")
                return CommandResult(0, "", "")

            runner = FakeRunner(handler)
            manager = StackManager(root / "stacks", config, runner)
            app = OvermindApp(config, manager, runner)
            server = OvermindServer(("127.0.0.1", 0), app)
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                connection = http.client.HTTPConnection("127.0.0.1", server.server_port)
                connection.request("GET", "/")
                response = connection.getresponse()
                response.read()
                self.assertEqual(response.status, 401)
                credentials = base64.b64encode(b"admin:secret").decode("ascii")
                connection.request(
                    "GET", "/api/state", headers={"Authorization": "Basic " + credentials}
                )
                response = connection.getresponse()
                payload = json.loads(response.read().decode("utf-8"))
                self.assertEqual(response.status, 200)
                self.assertEqual(payload["stacks"], [])
                connection.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
