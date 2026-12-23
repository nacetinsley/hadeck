# hadeck

One web interface for many websites across many HAProxy machines.

- **Controller:** the web interface. Holds your websites, certificates and history.
- **Agent:** runs beside HAProxy on each machine and connects out to the controller, so it works behind NAT.
- **Location:** one or more machines that serve the same websites with identical configuration.

Edits collect in a draft. When you apply them, every machine tests the new configuration first, then machines are updated one at a time. If one fails, the whole location goes back to what it was running. Websites keep working if the controller is down.

It is a single program with no dependencies besides HAProxy 2.4 or newer.

## Install on a Debian LXC

Build the programs with `./build.sh` (needs only Docker), then copy the one for your machine, usually `dist/hadeck-linux-amd64`. From a Proxmox host:

    pct push 101 hadeck-linux-amd64 /root/hadeck --perms 755

In the container, as root:

    ./hadeck install controller

This prints the address and a setup code for choosing the password. In the web interface, go to Locations, choose "Connect a machine", and run the command it shows on each HAProxy machine. The controller's own container can be one of them.

To upgrade, copy the new program over and run `./hadeck install controller` or `./hadeck install agent` again.

## Other places

| Where | How |
|---|---|
| Debian, Ubuntu, Alpine and other Linux with systemd or OpenRC | `hadeck install` as above |
| Docker | `docker compose up -d`, or the image with `agent` as the command |
| Anywhere without a service manager | `hadeck controller`, or `hadeck join ADDRESS TOKEN` then `hadeck agent`, which runs HAProxy itself |
| HAProxy controlled some other way | `hadeck agent -reload-cmd "..." -check-cmd "... {file}"` |

What has been tested: see "Testing" below. FreeBSD, macOS and Windows builds compile, but haven't been run.

## Ports

| Port | Purpose | Open to |
|---|---|---|
| 8443 | Web interface | You only. Never the internet. |
| 8444 | Agents connecting to the controller | Your HAProxy machines |
| 80, 443 | Websites | Visitors |

## Good to know

- The controller holds every private key and the Cloudflare token. Back up `/var/lib/hadeck` and protect it.
- Agents do what the controller says, and they run as root to manage HAProxy. Whoever controls the controller controls those machines.
- hadeck owns `haproxy.cfg` on the machines it manages. An existing file is backed up to `/var/lib/hadeck-agent/backups` and only replaced after you confirm. For anything that isn't a website, use "Extra HAProxy configuration" in a location's settings.
- There is no failover between machines. Use keepalived or DNS for that.
- Servers named only in `/etc/hosts` can be dropped after about 20 days without a reload. Use their IP address, or put the name in DNS.
- On SELinux systems such as Fedora and RHEL, HAProxy may be refused access to `/var/lib/hadeck-agent`. That hasn't been tested.
- Forgot the password? Run `hadeck reset-password` on the controller.

## Testing

`test/run.sh` needs Docker and Node. It runs the unit tests against HAProxy 2.6, 3.0 and 3.4, and an end-to-end test with a controller and three machines, including certificates from a local authority. `test/services.sh` tests `hadeck install` on real systemd.
