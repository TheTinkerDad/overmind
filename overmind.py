import base64
import binascii
import hmac
import ipaddress
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

POLL_INTERVAL = 10
MAX_BODY_SIZE = 65536


@dataclass
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


class CommandRunner:
    def run(self, args: List[str], timeout: int = 30) -> CommandResult:
        try:
            completed = subprocess.run(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
                check=False,
            )
            return CommandResult(completed.returncode, completed.stdout, completed.stderr)
        except subprocess.TimeoutExpired:
            return CommandResult(124, "", "Command timed out")
        except OSError as exc:
            return CommandResult(127, "", str(exc))


@dataclass
class Config:
    path: Path
    port: int = 8080
    allowed_ips: List[str] = field(default_factory=lambda: ["127.0.0.1", "::1"])
    admin_password: str = ""
    exclusive_groups: List[List[str]] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path) -> "Config":
        data: Dict[str, Any] = {}
        if path.exists():
            with path.open("r", encoding="utf-8") as handle:
                loaded = json.load(handle)
            if not isinstance(loaded, dict):
                raise ValueError("config.json must contain an object")
            data = loaded
        port = data.get("port", 8080)
        allowed = data.get("allowed_ips", data.get("whitelisted_ips", ["127.0.0.1", "::1"]))
        password = data.get("admin_password", "")
        groups = data.get("exclusive_groups", [])
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("port must be an integer between 1 and 65535")
        if not isinstance(allowed, list) or not all(isinstance(item, str) for item in allowed):
            raise ValueError("allowed_ips must be a list of IP addresses")
        for item in allowed:
            try:
                ipaddress.ip_address(item)
            except ValueError as exc:
                raise ValueError("Invalid allowed IP address: %s" % item) from exc
        if not isinstance(password, str):
            raise ValueError("admin_password must be a string")
        if not isinstance(groups, list):
            raise ValueError("exclusive_groups must be a list of groups")
        for group in groups:
            if not isinstance(group, list) or not all(isinstance(item, str) and item for item in group):
                raise ValueError("Each exclusive group must be a list of stack names")
        return cls(
            path=path,
            port=port,
            allowed_ips=list(allowed),
            admin_password=password,
            exclusive_groups=[list(group) for group in groups],
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "port": self.port,
            "allowed_ips": list(self.allowed_ips),
            "admin_password": self.admin_password,
            "exclusive_groups": [list(group) for group in self.exclusive_groups],
        }

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=self.path.name + ".", dir=str(self.path.parent)
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(self.to_dict(), handle, indent=2)
                handle.write("\n")
            os.chmod(temporary_name, 0o600)
            os.replace(temporary_name, self.path)
        finally:
            if os.path.exists(temporary_name):
                os.unlink(temporary_name)

    def ip_allowed(self, client: str) -> bool:
        try:
            address = ipaddress.ip_address(client.split("%", 1)[0])
        except ValueError:
            return False
        for item in self.allowed_ips:
            try:
                allowed = ipaddress.ip_address(item)
            except ValueError:
                continue
            if address == allowed:
                return True
            if address.version == 6 and address.ipv4_mapped == allowed:
                return True
            if allowed.version == 6 and allowed.ipv4_mapped == address:
                return True
        return False


@dataclass
class Stack:
    path: Path
    name: str
    services: List[str]
    raw: str
    mtime_ns: int
    status: str = "stopped"
    status_detail: str = ""
    error: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "services": list(self.services),
            "raw": self.raw,
            "status": self.status,
            "status_detail": self.status_detail,
            "error": self.error,
        }


@dataclass
class CachedCompose:
    mtime_ns: int
    stack: Stack


class StackManager:
    def __init__(self, stacks_dir: Path, config: Config, runner: CommandRunner):
        self.stacks_dir = stacks_dir
        self.stacks_dir.mkdir(parents=True, exist_ok=True)
        self.config = config
        self.runner = runner
        self._cache: Dict[Path, CachedCompose] = {}
        self._stacks: Dict[Path, Stack] = {}
        self._operations: Dict[Path, str] = {}
        self._lock = threading.RLock()
        self._operation_lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self.snapshot()
        if self._thread is None:
            self._thread = threading.Thread(
                target=self._loop, name="overmind-scanner", daemon=True
            )
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None

    def _loop(self) -> None:
        while not self._stop_event.wait(POLL_INTERVAL):
            try:
                self.snapshot()
            except Exception:
                continue

    def _files(self) -> List[Path]:
        files: List[Path] = []
        for pattern in ("docker-compose-*.yaml", "docker-compose-*.yml"):
            files.extend(path for path in self.stacks_dir.glob(pattern) if path.is_file())
        return sorted(set(files), key=lambda path: path.name)

    @staticmethod
    def _name_for_path(path: Path) -> str:
        prefix = "docker-compose-"
        name = path.name[len(prefix):-len(path.suffix)]
        return name or path.stem

    @staticmethod
    def _services_from_yaml(raw: str) -> List[str]:
        services: List[str] = []
        in_services = False
        services_indent = -1
        service_indent: Optional[int] = None
        for line in raw.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            indent = len(line) - len(line.lstrip(" "))
            content = line.strip()
            if not in_services:
                if indent == 0 and re.match(r"^services\s*:\s*(?:#.*)?$", content):
                    in_services = True
                    services_indent = indent
                continue
            if indent <= services_indent:
                break
            if service_indent is None:
                service_indent = indent
            if indent == service_indent:
                match = re.match(r"^[\"']?([A-Za-z0-9_.-]+)[\"']?\s*:", content)
                if match:
                    services.append(match.group(1))
        return services

    def _parse_services(self, path: Path, raw: str) -> List[str]:
        result = self.runner.run(
            ["docker", "compose", "-f", str(path), "config", "--services"],
            timeout=15,
        )
        if result.returncode == 0:
            return [line.strip() for line in result.stdout.splitlines() if line.strip()]
        return self._services_from_yaml(raw)

    def scan(self) -> None:
        with self._lock:
            files = self._files()
            current_paths = set(files)
            for path in list(self._cache):
                if path not in current_paths:
                    del self._cache[path]
            for path in files:
                try:
                    mtime_ns = path.stat().st_mtime_ns
                except OSError:
                    continue
                cached = self._cache.get(path)
                if cached is not None and cached.mtime_ns == mtime_ns:
                    continue
                raw = ""
                services: List[str] = []
                error = ""
                try:
                    raw = path.read_text(encoding="utf-8", errors="replace")
                    services = self._parse_services(path, raw)
                except OSError as exc:
                    error = str(exc)
                stack = Stack(
                    path=path,
                    name=self._name_for_path(path),
                    services=services,
                    raw=raw,
                    mtime_ns=mtime_ns,
                    error=error,
                )
                self._cache[path] = CachedCompose(mtime_ns, stack)
            self._stacks = {path: cached.stack for path, cached in self._cache.items()}

    @staticmethod
    def _parse_ps_output(output: str) -> List[Dict[str, Any]]:
        text = output.strip()
        if not text:
            return []
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            items: List[Any] = []
            for line in text.splitlines():
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(item, list):
                    items.extend(item)
                else:
                    items.append(item)
            if not items:
                raise ValueError("Could not parse docker compose ps output")
            data = items
        if isinstance(data, dict) and isinstance(data.get("containers"), list):
            data = data["containers"]
        elif isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            raise ValueError("Unexpected docker compose ps output")
        return [item for item in data if isinstance(item, dict)]

    @staticmethod
    def _aggregate_status(containers: List[Dict[str, Any]]) -> Tuple[str, str]:
        if not containers:
            return "stopped", "No containers"
        states: List[str] = []
        healths: List[str] = []
        for container in containers:
            state = str(container.get("State", container.get("state", ""))).lower()
            status_text = str(container.get("Status", container.get("status", ""))).lower()
            if not state and status_text.startswith("up"):
                state = "running"
            health = str(container.get("Health", container.get("health", ""))).lower()
            if not health:
                for candidate in ("unhealthy", "healthy", "starting"):
                    if candidate in status_text:
                        health = candidate
                        break
            states.append(state)
            healths.append(health)
        running_count = states.count("running")
        if running_count == 0:
            return "stopped", "No running containers"
        if "unhealthy" in healths:
            return "unhealthy", "One or more containers are unhealthy"
        if "starting" in healths or "restarting" in states:
            return "starting", "Containers are starting"
        if running_count < len(containers):
            return "starting", "%d/%d containers running" % (running_count, len(containers))
        return "healthy", "%d/%d containers running" % (running_count, len(containers))

    def _docker_status(self, stack: Stack) -> Tuple[str, str, str]:
        with self._lock:
            operation = self._operations.get(stack.path)
        if operation:
            return operation, "Operation in progress", ""
        result = self.runner.run(
            [
                "docker",
                "compose",
                "-f",
                str(stack.path),
                "-p",
                stack.name,
                "ps",
                "--format",
                "json",
            ],
            timeout=20,
        )
        if result.returncode != 0:
            message = result.stderr.strip() or result.stdout.strip() or "Docker status unavailable"
            return "unknown", "", message
        try:
            containers = self._parse_ps_output(result.stdout)
            status, detail = self._aggregate_status(containers)
            return status, detail, ""
        except ValueError as exc:
            return "unknown", "", str(exc)

    def _refresh_status(self) -> None:
        with self._lock:
            stacks = list(self._stacks.values())
        for stack in stacks:
            status, detail, error = self._docker_status(stack)
            with self._lock:
                current = self._stacks.get(stack.path)
                if current is stack:
                    current.status = status
                    current.status_detail = detail
                    current.error = error

    def snapshot(self) -> List[Dict[str, Any]]:
        self.scan()
        self._refresh_status()
        with self._lock:
            return [stack.as_dict() for stack in self._stacks.values()]

    def get_stack(self, name: str) -> Stack:
        with self._lock:
            matches = [stack for stack in self._stacks.values() if stack.name == name]
        if not matches:
            raise KeyError(name)
        if len(matches) > 1:
            raise RuntimeError("Duplicate stack name: %s" % name)
        return matches[0]

    @staticmethod
    def _compose_command(stack: Stack, operation: str) -> List[str]:
        command = [
            "docker",
            "compose",
            "-f",
            str(stack.path),
            "-p",
            stack.name,
        ]
        if operation == "up":
            command.extend(["up", "-d"])
        else:
            command.append(operation)
        return command

    @staticmethod
    def _error_message(result: CommandResult) -> str:
        return result.stderr.strip() or result.stdout.strip() or "Docker command failed"

    def _stop_exclusive(self, stack: Stack) -> None:
        with self._lock:
            groups = [
                list(group)
                for group in self.config.exclusive_groups
                if stack.name in group
            ]
        self._refresh_status()
        for group in groups:
            for other_name in group:
                if other_name == stack.name:
                    continue
                try:
                    other = self.get_stack(other_name)
                except KeyError:
                    continue
                if other.status == "stopped":
                    continue
                with self._lock:
                    self._operations[other.path] = "stopping"
                try:
                    result = self.runner.run(
                        self._compose_command(other, "stop"), timeout=180
                    )
                finally:
                    with self._lock:
                        self._operations.pop(other.path, None)
                if result.returncode != 0:
                    raise RuntimeError(
                        "Could not stop exclusive stack %s: %s"
                        % (other.name, self._error_message(result))
                    )

    def perform_action(self, name: str, action: str) -> CommandResult:
        if action not in ("start", "stop", "restart"):
            raise ValueError("Unsupported stack action")
        with self._operation_lock:
            stack = self.get_stack(name)
            if action == "start":
                self._stop_exclusive(stack)
            operation = {"start": "starting", "stop": "stopping", "restart": "starting"}[action]
            compose_operation = "up" if action == "start" else action
            with self._lock:
                self._operations[stack.path] = operation
            try:
                result = self.runner.run(
                    self._compose_command(stack, compose_operation), timeout=180
                )
            finally:
                with self._lock:
                    self._operations.pop(stack.path, None)
            self._refresh_status()
            if result.returncode != 0:
                raise RuntimeError(self._error_message(result))
            return result

    def _down_all_locked(self) -> List[Tuple[str, CommandResult]]:
        self.scan()
        with self._lock:
            stacks = list(self._stacks.values())
        results: List[Tuple[str, CommandResult]] = []
        for stack in stacks:
            with self._lock:
                self._operations[stack.path] = "stopping"
            try:
                result = self.runner.run(
                    self._compose_command(stack, "down"), timeout=180
                )
            finally:
                with self._lock:
                    self._operations.pop(stack.path, None)
            results.append((stack.name, result))
        self._refresh_status()
        return results

    def down_all(self) -> List[Tuple[str, CommandResult]]:
        with self._operation_lock:
            return self._down_all_locked()

    def power_action(self, action: str) -> Tuple[CommandResult, List[Tuple[str, CommandResult]]]:
        if action not in ("shutdown", "reboot"):
            raise ValueError("Unsupported host action")
        with self._operation_lock:
            results = self._down_all_locked()
            failures = [name for name, result in results if result.returncode != 0]
            if failures:
                return (
                    CommandResult(1, "", "Could not stop stacks: %s" % ", ".join(failures)),
                    results,
                )
            command = ["systemctl", "poweroff" if action == "shutdown" else "reboot"]
            return self.runner.run(command, timeout=15), results


def format_uptime(seconds: float) -> str:
    remaining = max(0, int(seconds))
    days, remaining = divmod(remaining, 86400)
    hours, remaining = divmod(remaining, 3600)
    minutes = remaining // 60
    if days:
        return "%dd %dh %dm" % (days, hours, minutes)
    if hours:
        return "%dh %dm" % (hours, minutes)
    return "%dm" % minutes


def host_info(runner: CommandRunner) -> Dict[str, str]:
    uptime = "unknown"
    try:
        uptime_text = Path("/proc/uptime").read_text(encoding="utf-8").split()
        uptime = format_uptime(float(uptime_text[0]))
    except (OSError, ValueError, IndexError):
        pass
    result = runner.run(
        ["docker", "version", "--format", "{{.Server.Version}}"], timeout=10
    )
    if result.returncode != 0 or not result.stdout.strip():
        result = runner.run(["docker", "--version"], timeout=10)
    docker_version = result.stdout.strip() if result.returncode == 0 else "Unavailable"
    return {
        "uptime": uptime,
        "os": platform.platform(),
        "docker_version": docker_version or "Unavailable",
    }


def run_init_script(path: Path, runner: CommandRunner) -> None:
    if not path.exists():
        return
    result = runner.run(["bash", str(path)], timeout=30)
    if result.returncode != 0:
        message = result.stderr.strip() or result.stdout.strip() or "init.sh failed"
        print("Overmind init script: %s" % message, file=sys.stderr)


INDEX_HTML = r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Overmind</title>
<style>
:root {
  color-scheme: dark;
  --background: #090909;
  --panel: #171717;
  --panel-light: #242424;
  --text: #f5f5f5;
  --muted: #b9b9b9;
  --red: #a62b35;
  --red-light: #d45862;
  --line: #3b3b3b;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--background);
  color: var(--text);
  font: 16px/1.45 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}
header {
  padding: 1.5rem clamp(1rem, 4vw, 4rem);
  background: linear-gradient(135deg, #250b0e, var(--background));
  border-bottom: 1px solid var(--red);
}
h1, h2, h3, p { margin-top: 0; }
h1 { margin-bottom: .25rem; letter-spacing: .04em; }
header p { margin-bottom: 0; color: var(--muted); }
main { max-width: 150rem; margin: 0 auto; padding: clamp(1rem, 3vw, 3rem); }
.panel {
  margin-bottom: 1.5rem;
  padding: clamp(1rem, 2vw, 1.75rem);
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: .75rem;
}
.section-heading { display: flex; align-items: baseline; justify-content: space-between; gap: 1rem; }
.section-heading h2 { margin-bottom: 1rem; }
#refresh-status, .muted { color: var(--muted); font-size: .9rem; }
dl { display: grid; grid-template-columns: repeat(auto-fit, minmax(12rem, 1fr)); gap: 1rem; margin: 0 0 1rem; }
dl div { min-width: 0; }
dt { color: var(--muted); font-size: .85rem; text-transform: uppercase; letter-spacing: .06em; }
dd { margin: .25rem 0 0; overflow-wrap: anywhere; }
details { margin-top: 1rem; }
summary { cursor: pointer; color: var(--red-light); font-weight: 650; }
button {
  min-height: 2.75rem;
  padding: .65rem 1rem;
  border: 1px solid var(--red);
  border-radius: .45rem;
  background: var(--red);
  color: white;
  font: inherit;
  font-weight: 650;
  cursor: pointer;
}
button:hover { background: var(--red-light); }
button:disabled { cursor: wait; opacity: .55; }
button.secondary { background: transparent; color: var(--text); border-color: var(--line); }
.button-row { display: flex; flex-wrap: wrap; gap: .65rem; margin-top: 1rem; }
#stacks { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 20rem), 1fr)); gap: 1rem; }
.stack-card { padding: 1rem; background: var(--panel-light); border: 1px solid var(--line); border-radius: .6rem; min-width: 0; }
.stack-header { display: flex; align-items: center; gap: .65rem; }
.stack-header h3 { margin: 0; overflow-wrap: anywhere; }
.status-light { display: inline-block; flex: 0 0 auto; width: 1rem; height: 1rem; border-radius: 50%; border: 1px solid #ffffff55; }
.status-stopped, .status-unknown { background: #777; }
.status-unhealthy { background: #e87522; }
.status-starting, .status-stopping { background: #e5c32e; }
.status-healthy { background: #35b86b; }
.status-text { color: var(--muted); text-transform: capitalize; }
.services { margin: .8rem 0; color: var(--muted); overflow-wrap: anywhere; }
.compose-file { max-height: 28rem; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; color: #dedede; }
.error { color: #ff9299; overflow-wrap: anywhere; }
.message { min-height: 1.5rem; margin: 1rem 0 0; color: var(--muted); }
.confirm { display: flex; gap: .6rem; align-items: flex-start; margin: 1rem 0; }
.confirm input { width: 1.2rem; height: 1.2rem; accent-color: var(--red); }
@media (min-width: 80rem) { body { font-size: 18px; } }
@media (max-width: 32rem) { main { padding: .75rem; } .panel { padding: 1rem; } .button-row button { flex: 1 1 8rem; } }
</style>
</head>
<body>
<header><h1>Overmind</h1><p>Docker host control</p></header>
<main>
<section class="panel" aria-labelledby="host-heading">
<h2 id="host-heading">Host</h2>
<dl>
<div><dt>Uptime</dt><dd id="host-uptime">Loading...</dd></div>
<div><dt>OS version</dt><dd id="host-os">Loading...</dd></div>
<div><dt>Docker version</dt><dd id="host-docker">Loading...</dd></div>
</dl>
<details><summary>Power actions...</summary>
<label class="confirm"><input type="checkbox" id="power-confirm"> I confirm that I want to stop all stacks and power off or reboot this host.</label>
<div class="button-row"><button id="shutdown-button" class="secondary">Shutdown host</button><button id="reboot-button" class="secondary">Reboot host</button></div>
<p id="power-message" class="message" role="status"></p>
</details>
</section>
<section class="panel" aria-labelledby="stacks-heading">
<div class="section-heading"><h2 id="stacks-heading">Stacks</h2><span id="refresh-status" class="muted"></span></div>
<div id="stacks"></div>
</section>
<p id="global-message" class="message" role="status"></p>
</main>
<script>
const message = document.getElementById('global-message');
let loading = false;
function makeElement(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
function showMessage(text, isError) {
  message.textContent = text;
  message.className = isError ? 'message error' : 'message';
}
async function stackAction(name, action, button) {
  button.disabled = true;
  try {
    const response = await fetch('/api/stacks/' + encodeURIComponent(name) + '/' + action, {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Action failed');
    showMessage(name + ': ' + action + ' completed', false);
  } catch (error) {
    showMessage(error.message, true);
  } finally {
    button.disabled = false;
    loadState();
  }
}
function renderStacks(stacks) {
  const container = document.getElementById('stacks');
  container.textContent = '';
  if (!stacks.length) {
    container.appendChild(makeElement('p', 'muted', 'No compose stacks found.'));
    return;
  }
  const allowedStatuses = ['stopped', 'unhealthy', 'starting', 'stopping', 'healthy', 'unknown'];
  stacks.forEach((stack) => {
    const card = makeElement('article', 'stack-card');
    const header = makeElement('div', 'stack-header');
    const status = allowedStatuses.includes(stack.status) ? stack.status : 'unknown';
    header.appendChild(makeElement('span', 'status-light status-' + status));
    header.appendChild(makeElement('h3', '', stack.name));
    header.appendChild(makeElement('span', 'status-text', stack.status));
    card.appendChild(header);
    card.appendChild(makeElement('p', 'status-text', stack.status_detail || ''));
    const services = stack.services.length ? stack.services.join(' · ') : 'No services detected';
    card.appendChild(makeElement('p', 'services', services));
    if (stack.error) card.appendChild(makeElement('p', 'error', stack.error));
    const buttons = makeElement('div', 'button-row');
    ['start', 'stop', 'restart'].forEach((action) => {
      const button = makeElement('button', 'secondary', action[0].toUpperCase() + action.slice(1));
      button.addEventListener('click', () => stackAction(stack.name, action, button));
      buttons.appendChild(button);
    });
    card.appendChild(buttons);
    const details = makeElement('details');
    details.appendChild(makeElement('summary', '', 'Details...'));
    details.appendChild(makeElement('pre', 'compose-file', stack.raw));
    card.appendChild(details);
    container.appendChild(card);
  });
}
async function loadState() {
  if (loading) return;
  loading = true;
  try {
    const response = await fetch('/api/state', {cache: 'no-store'});
    if (!response.ok) throw new Error('Could not load state (' + response.status + ')');
    const data = await response.json();
    document.getElementById('host-uptime').textContent = data.host.uptime;
    document.getElementById('host-os').textContent = data.host.os;
    document.getElementById('host-docker').textContent = data.host.docker_version;
    document.getElementById('refresh-status').textContent = 'Updated ' + new Date().toLocaleTimeString();
    renderStacks(data.stacks);
  } catch (error) {
    showMessage(error.message, true);
  } finally {
    loading = false;
  }
}
async function powerAction(action) {
  const confirmation = document.getElementById('power-confirm');
  const powerMessage = document.getElementById('power-message');
  if (!confirmation.checked) {
    powerMessage.textContent = 'Confirm the power action first.';
    powerMessage.className = 'message error';
    return;
  }
  try {
    const response = await fetch('/api/host/' + action, {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({confirm: true})
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Power action failed');
    powerMessage.textContent = action + ' requested.';
    powerMessage.className = 'message';
  } catch (error) {
    powerMessage.textContent = error.message;
    powerMessage.className = 'message error';
  }
}
document.getElementById('shutdown-button').addEventListener('click', () => powerAction('shutdown'));
document.getElementById('reboot-button').addEventListener('click', () => powerAction('reboot'));
loadState();
setInterval(loadState, 10000);
</script>
</body>
</html>
'''

SETUP_HTML = r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Set up Overmind</title>
<style>
:root { color-scheme: dark; }
body { margin: 0; background: #090909; color: #f5f5f5; font: 16px/1.5 system-ui, sans-serif; }
main { max-width: 32rem; margin: 10vh auto; padding: 2rem; background: #171717; border: 1px solid #a62b35; border-radius: .75rem; }
h1 { color: #d45862; }
label { display: block; margin-top: 1rem; }
input { width: 100%; padding: .75rem; margin-top: .35rem; background: #090909; color: #f5f5f5; border: 1px solid #555; border-radius: .35rem; font: inherit; }
button { width: 100%; margin-top: 1.5rem; padding: .75rem; background: #a62b35; color: white; border: 0; border-radius: .35rem; font: inherit; font-weight: bold; cursor: pointer; }
#message { color: #ff9299; min-height: 1.5rem; }
</style>
</head>
<body>
<main>
<h1>Set up Overmind</h1>
<p>Choose an admin password. It will be stored in config.json.</p>
<form id="setup-form">
<label>Admin password<input type="password" name="password" required autocomplete="new-password"></label>
<label>Confirm password<input type="password" name="confirm_password" required autocomplete="new-password"></label>
<button type="submit">Save password</button>
</form>
<p id="message" role="alert"></p>
</main>
<script>
document.getElementById('setup-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = new FormData(form);
  const body = new URLSearchParams();
  data.forEach((value, key) => body.append(key, value));
  const response = await fetch('/setup', {
    method: 'POST',
    headers: {'Content-Type': 'application/x-www-form-urlencoded'},
    body: body.toString()
  });
  if (response.ok) {
    window.location.reload();
    return;
  }
  const result = await response.json();
  document.getElementById('message').textContent = result.error || 'Setup failed';
});
</script>
</body>
</html>
'''


class OvermindApp:
    def __init__(self, config: Config, manager: StackManager, runner: CommandRunner):
        self.config = config
        self.manager = manager
        self.runner = runner
        self._setup_lock = threading.Lock()

    def state(self) -> Dict[str, Any]:
        return {
            "stacks": self.manager.snapshot(),
            "host": host_info(self.runner),
            "poll_interval": POLL_INTERVAL,
        }

    def setup_password(self, password: str, confirmation: str) -> None:
        with self._setup_lock:
            if self.config.admin_password:
                raise PermissionError("Password setup is already complete")
            if not password:
                raise ValueError("Password cannot be empty")
            if password != confirmation:
                raise ValueError("Passwords do not match")
            self.config.admin_password = password
            self.config.save()


class OvermindHandler(BaseHTTPRequestHandler):
    server_version = "Overmind/1.0"

    @property
    def app(self) -> OvermindApp:
        return self.server.app

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'",
        )
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def _send_html(self, status: int, body: str) -> None:
        self._send_bytes(status, body.encode("utf-8"), "text/html; charset=utf-8")

    def _send_json(
        self,
        status: int,
        data: Dict[str, Any],
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self._send_bytes(
            status,
            json.dumps(data).encode("utf-8"),
            "application/json; charset=utf-8",
            extra_headers,
        )

    def _check_ip(self) -> bool:
        if self.app.config.ip_allowed(self.client_address[0]):
            return True
        self._send_json(403, {"error": "IP address is not whitelisted"})
        return False

    def _check_auth(self) -> bool:
        header = self.headers.get("Authorization", "")
        try:
            scheme, encoded = header.split(" ", 1)
            if scheme.lower() != "basic":
                raise ValueError
            decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
            username, password = decoded.split(":", 1)
        except (ValueError, binascii.Error, UnicodeDecodeError):
            self._send_json(
                401,
                {"error": "Authentication required"},
                {"WWW-Authenticate": 'Basic realm="Overmind", charset="UTF-8"'},
            )
            return False
        expected = self.app.config.admin_password.encode("utf-8")
        supplied = password.encode("utf-8")
        if username != "admin" or not hmac.compare_digest(supplied, expected):
            self._send_json(
                401,
                {"error": "Authentication required"},
                {"WWW-Authenticate": 'Basic realm="Overmind", charset="UTF-8"'},
            )
            return False
        return True

    def _read_body(self) -> bytes:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            raise ValueError("Content-Length is required")
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length") from exc
        if length < 0 or length > MAX_BODY_SIZE:
            raise ValueError("Request body is too large")
        return self.rfile.read(length)

    def _read_setup(self) -> Tuple[str, str]:
        body = self._read_body()
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type == "application/x-www-form-urlencoded":
            values = parse_qs(body.decode("utf-8"), keep_blank_values=True)
            return (
                values.get("password", [""])[0],
                values.get("confirm_password", [""])[0],
            )
        if content_type == "application/json":
            data = json.loads(body.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Setup data must be an object")
            return (
                str(data.get("password", "")),
                str(data.get("confirm_password", "")),
            )
        raise ValueError("Unsupported content type")

    def do_GET(self) -> None:
        if not self._check_ip():
            return
        path = urlparse(self.path).path
        if path == "/setup":
            if self.app.config.admin_password:
                if not self._check_auth():
                    return
                self._send_json(404, {"error": "Not found"})
                return
            self._send_html(200, SETUP_HTML)
            return
        if not self.app.config.admin_password:
            if path == "/" or path == "/index.html":
                self._send_html(200, SETUP_HTML)
            else:
                self._send_json(401, {"error": "Password setup required"})
            return
        if not self._check_auth():
            return
        if path == "/" or path == "/index.html":
            self._send_html(200, INDEX_HTML)
            return
        if path == "/api/state":
            try:
                self._send_json(200, self.app.state())
            except Exception as exc:
                self._send_json(500, {"error": str(exc) or "Could not load state"})
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if not self._check_ip():
            return
        path = urlparse(self.path).path
        if path == "/setup":
            if self.app.config.admin_password:
                if not self._check_auth():
                    return
                self._send_json(403, {"error": "Setup is already complete"})
                return
            try:
                password, confirmation = self._read_setup()
                self.app.setup_password(password, confirmation)
            except PermissionError as exc:
                self._send_json(403, {"error": str(exc)})
                return
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_bytes(204, b"", "text/plain; charset=utf-8")
            return
        if not self.app.config.admin_password:
            self._send_json(401, {"error": "Password setup required"})
            return
        if not self._check_auth():
            return
        match = re.fullmatch(r"/api/stacks/([^/]+)/(start|stop|restart)", path)
        if match:
            name = unquote(match.group(1))
            action = match.group(2)
            try:
                self.app.manager.perform_action(name, action)
            except KeyError:
                self._send_json(404, {"error": "Stack not found"})
                return
            except (RuntimeError, ValueError) as exc:
                self._send_json(409, {"error": str(exc)})
                return
            self._send_json(200, {"ok": True, "stack": name, "action": action})
            return
        if path in ("/api/host/shutdown", "/api/host/reboot"):
            try:
                data = json.loads(self._read_body().decode("utf-8"))
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": str(exc) or "Invalid JSON"})
                return
            if not isinstance(data, dict) or data.get("confirm") is not True:
                self._send_json(400, {"error": "Explicit confirmation is required"})
                return
            action = "shutdown" if path.endswith("shutdown") else "reboot"
            try:
                result, _ = self.app.manager.power_action(action)
            except (RuntimeError, ValueError) as exc:
                self._send_json(409, {"error": str(exc)})
                return
            if result.returncode != 0:
                self._send_json(500, {"error": result.stderr.strip() or "Power action failed"})
                return
            self._send_json(202, {"ok": True, "action": action})
            return
        self._send_json(404, {"error": "Not found"})


class OvermindServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: Tuple[str, int], app: OvermindApp):
        self.app = app
        super().__init__(address, OvermindHandler)


def load_config_for_startup(root: Path) -> Tuple[Optional[Config], int]:
    config_path = root / "config.json"
    if not config_path.exists():
        try:
            Config(path=config_path).save()
        except OSError as exc:
            print("Could not generate config.json: %s" % exc, file=sys.stderr)
            return None, 1
        print(
            "Default config.json generated. Inspect and change it, then restart the application.",
            flush=True,
        )
        return None, 0
    try:
        config = Config.load(config_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print("Could not load config.json: %s" % exc, file=sys.stderr)
        return None, 1
    if not config.admin_password.strip():
        print(
            "admin_password is empty in config.json. Set a password and restart the application.",
            flush=True,
        )
        return None, 1
    return config, 0


def main() -> int:
    root = Path(__file__).resolve().parent
    config, status = load_config_for_startup(root)
    if config is None:
        return status
    runner = CommandRunner()
    run_init_script(root / "init.sh", runner)
    manager = StackManager(root / "stacks", config, runner)
    app = OvermindApp(config, manager, runner)
    server: Optional[OvermindServer] = None
    try:
        manager.start()
        server = OvermindServer(("0.0.0.0", config.port), app)
        print("Overmind listening on port %d" % config.port, flush=True)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        print("Could not start Overmind: %s" % exc, file=sys.stderr)
        return 1
    finally:
        if server is not None:
            server.server_close()
        manager.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
