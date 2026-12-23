# hadeck

One web interface for many websites across many HAProxy machines.

- **Controller:** the web interface. Holds your websites, certificates and history.
- **Agent:** runs beside HAProxy on each machine and connects out to the controller, so it works behind NAT.
- **Location:** one or more machines that serve the same websites with identical configuration.

Edits collect in a draft. When you apply them, every machine tests the new configuration first, then machines are updated one at a time. If one fails, the whole location goes back to what it was running. Websites keep working if the controller is down.

It is a single program with no dependencies besides HAProxy 2.4 or newer.

## Install on a Debian LXC

Download the program for your machine from the [latest release](https://github.com/nacetinsley/hadeck/releases/latest), usually `hadeck-linux-amd64`. Or build it with `./build.sh 0.2.0` (any version number), which needs only Docker and puts it in `dist/`. From a Proxmox host:

    pct push 101 hadeck-linux-amd64 /root/hadeck --perms 755

In the container, as root:

    ./hadeck install controller

This prints the address and a setup code for choosing the password. In the web interface, go to Locations, choose "Connect a machine", and run the command it shows on each HAProxy machine. The controller's own container can be one of them.

## Updates

The Updates page updates the controller and then every machine, one at a time. HAProxy isn't restarted. A version that can't start, or an agent that can't reach its controller afterwards, is replaced by the previous version automatically, and the remaining machines are left alone.

New versions come from either:

- **GitHub releases.** Choose "Save and check now" on the Updates page once, and hadeck checks every day from then on. It never installs anything by itself. If you use a private fork, enter its name and a fine-grained token for that project only, with Contents set to read-only.
- **A release file**, `hadeck-VERSION.tar.gz`, made by `./build.sh VERSION` and added on the Updates page.

To publish a version on GitHub, push a tag. The workflow in `.github/workflows/release.yml` tests, builds and publishes it:

    git tag v0.2.0 && git push origin v0.2.0

Versions before 0.2.0 can't update themselves. Copy the new program over once and run `./hadeck install controller`, and `./hadeck install agent` on each machine. Containers are updated by replacing the image.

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
- Whoever can publish releases to the GitHub project chooses what the Updates page offers. Checksums catch damaged files, not a compromised GitHub account.
- Agents do what the controller says, and they run as root to manage HAProxy. Whoever controls the controller controls those machines.
- hadeck owns `haproxy.cfg` on the machines it manages. An existing file is backed up to `/var/lib/hadeck-agent/backups` and only replaced after you confirm. For anything that isn't a website, use "Extra HAProxy configuration" in a location's settings.
- There is no failover between machines. Use keepalived or DNS for that.
- Servers named only in `/etc/hosts` can be dropped after about 20 days without a reload. Use their IP address, or put the name in DNS.
- On SELinux systems such as Fedora and RHEL, HAProxy may be refused access to `/var/lib/hadeck-agent`. That hasn't been tested.
- Forgot the password? Run `hadeck reset-password` on the controller.

## Testing

`test/run.sh` needs Docker and Node. It runs the unit tests against HAProxy 2.6, 3.0 and 3.4, and an end-to-end test with a controller and three machines, including certificates from a local authority. `test/services.sh` tests `hadeck install` and updates, including versions broken on purpose, on real systemd and OpenRC.

## License

hadeck is available under the [MIT license](LICENSE). Its programs contain code from the Go project, under the license in [THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES). hadeck doesn't include HAProxy, which has its own license, but a Docker image built from the `Dockerfile` does.

HAProxy® is a registered trademark of HAProxy Technologies SAS, which is not affiliated with hadeck and does not endorse it.
