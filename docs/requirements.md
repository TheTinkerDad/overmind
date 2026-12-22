# Project Overmind

The goal of this project is to have an easy to access LAN-only web ui for managing the basic functions of a Docker host running various AI experiments.
Functions include starting, stopping, restarting Docker compose stacks and shutting down or rebooting the host machine.

## Implementation details

Overmind is implemented in Python 3.9 (which is already installed on this machine) with as few extra dependencies as possible.
The UI should be responsive, comfortably usable from a mobile phone or from a 4K screen, but simple. Color palette preference is dark red, black, white and their various shades.
The UI should be a single page design, foldable subsections (example: "Advanced settings...") are preferred over popups wherever possible.

## Functionality

Overmind is an overview application for docker compose stacks. It should scan its work folder called "stacks" for docker compose yaml files, typically named "docker-compose-stackname.yaml" at startup and every 10 seconds. Each docker compose file equals to one stack - e.g. a stack of docker services.
Stacks should not be re-parsed from the compose files every 10 seconds, only if the file's modified date indicates a modification since the last time it was checked.
When a new or modified file has been found, it should be parsed and the UI should be refreshed to show it along with the other stacks.
The UI should display stacks in a user friendly format - e.g stack name and services contained within the stack, but not all the volumes, network configs, etc. of the contained docker services.
Each stack should have a clear status light signaling whether the stack or running or not and are the services healthy or not, e.g. gray for stopped, orange for unhealthy, yellow for starting/stopping, green for healthy.
For each stack there should be a "Details..." button unfolding a subsection showing the docker compose file as it is.
For each stack there should be buttons to start/stop/restart the given stack - these should trigger the matching docker compose commands on the given stack.
For the Docker operations like "docker compose up", etc. the latest Docker CLI is already installed on the machine.
The UI should have a "Host" section which contains basic info about the host - uptime, OS version, docker version and a button for shutting down and rebooting the host machine.
Upon shutting down the host machine, all stacks should be stopped down via "docker compose down".
Next to the "stacks" directory there should be bash script called init.sh which is a one time init script that should be called whenever Overmind starts. By default this file should be a placeholder with an echo command simply telling that the file has been executed.

## Configuration

Besides the stacks folder there should be a config.json file which contains the following configuration:
 - A list of whitelisted IP addresses - Overmind should be only accessible from these
 - A port Overmind is running on
 - An admin password - yes, simply as clear text in this config file for now. By default it should be empty and Overmind should ask for setting up a password on the first run, which gets saved into the config file.
 - A list of exclusions - this describes whether stack 1 can run at the same time as stack 2 or stack 3, etc. Let's say stack 1 and stack 2 are exclusive. If I click Start on stack 1 and stack 2 is running, stack 2 should be gracefully stopped before stack 1 is started.

## Post-design improvements

- Added automatic default `config.json` generation with startup instructions, and prevented startup when `admin_password` is empty.
- Added explicit confirmation and failure-safe handling for host shutdown and reboot, including stopping all stacks before either action.
- Added support for overlapping exclusive stack groups and both `.yaml` and `.yml` compose files.
- Added a YAML service-name fallback when Docker Compose cannot parse a file.
- Added automated tests with mocked Docker commands and no host power-action execution.
- Added repository ignore rules for local configuration and stack contents while preserving the stacks placeholder.
