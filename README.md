# Overmind

Overmind is a small LAN-only web interface for managing Docker Compose stacks and basic Docker host operations. It uses Python 3.9 and only the Python standard library.

## Features

- Discovers `docker-compose-*.yaml` and `docker-compose-*.yml` files in `stacks/`
- Caches compose parsing and checks for changes every 10 seconds
- Shows stack services, raw compose details, and health status
- Starts, stops, and restarts stacks with Docker Compose
- Stops mutually exclusive stacks before starting another stack
- Shows host uptime, OS, and Docker version
- Shuts down or reboots the host after confirmation, stopping all stacks first
- Runs `init.sh` whenever Overmind starts

## Requirements

- Python 3.9
- Docker with the Docker Compose CLI plugin
- Bash for `init.sh`
- `systemctl` and sufficient privileges for host shutdown and reboot operations

## Start Overmind

```bash
python3.9 overmind.py
```

The server listens on port `8080` by default. If `config.json` does not exist, Overmind generates a default file and exits. Inspect and edit the file, set a non-empty `admin_password`, and restart the application. Overmind will not start while the password is empty.

The default whitelist contains only localhost addresses. Add the IP addresses of devices that should access Overmind to `allowed_ips` in `config.json`, then restart the application.

## Configuration

`config.json` is intentionally excluded from Git because it contains the cleartext admin password. If it does not exist, Overmind generates a default file and exits so you can inspect and change it before restarting. Its structure is:

```json
{
  "port": 8080,
  "allowed_ips": [
    "127.0.0.1",
    "::1",
    "192.168.1.50"
  ],
  "admin_password": "",
  "exclusive_groups": [
    ["stack1", "stack2"]
  ]
}
```

Each exclusive group contains stack names that cannot run concurrently. Overmind uses the stack names derived from filenames such as `docker-compose-stack1.yaml`.

For a more complicated setup, groups can overlap:

```json
{
  "exclusive_groups": [
    ["stack1", "stack2", "stack3"],
    ["stack3", "stack4"],
    ["stack5", "stack6"]
  ]
}
```

In this example, `stack1`, `stack2`, and `stack3` are mutually exclusive, while `stack3` is also exclusive with `stack4`. Thus, starting `stack3` while `stack1` and `stack4` are running stops both before starting it. `stack1` and `stack4` can run together because they do not share a group. The `stack5` and `stack6` pair is independent of the other groups.

Overmind uses HTTP Basic authentication and does not encrypt traffic. Use it only on a trusted LAN and protect `config.json` appropriately.

## Stacks and initialization

Place Compose files in `stacks/`, for example:

```text
stacks/docker-compose-stack1.yaml
stacks/docker-compose-stack2.yml
```

The `init.sh` file beside `stacks/` is executed on every application start. Replace its placeholder command with any initialization commands your host requires.

## Host power actions

Shutdown and reboot require an explicit confirmation in the UI. Overmind runs `docker compose down` for every discovered stack before invoking `systemctl poweroff` or `systemctl reboot`. If a stack cannot be stopped, the power action is not attempted.

## Tests

```bash
PYTHONDONTWRITEBYTECODE=1 python3.9 -m unittest -v
```

The tests mock Docker commands and do not execute host shutdown or reboot actions.
