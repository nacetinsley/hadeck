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

This prints the address and a setup code for choosing the password. In the web interface, go to Locations, choose "Connect a machine", and run the command it shows on each HAProxy machine. The controller's own container can be one of them. For machines at other sites, see [Connecting machines over Tailscale](#connecting-machines-over-tailscale).

## Connecting machines over Tailscale

Agents connect out to the controller on port 8444. If a machine can't reach the controller directly, for example because it's at another site, put both on the same [Tailscale](https://tailscale.com) network. No ports need forwarding for hadeck, and visitors still reach your websites through ports 80 and 443 as before.

1. **In a Proxmox LXC, give the container the network device Tailscale needs.** Skip this on virtual and physical machines. On the Proxmox host, with your container's number instead of 101:

       pct set 101 --dev0 /dev/net/tun
       pct shutdown 101
       pct start 101

   If the container already has a `dev0`, use the next free number, such as `--dev1`.

2. **Install Tailscale on the controller and on each HAProxy machine**, as root, and open the link it prints to sign in. This needs `curl`:

       curl -fsSL https://tailscale.com/install.sh | sh
       tailscale up

3. **Find the controller's Tailscale address.** On the controller, run `tailscale ip -4`. It starts with `100.`.

4. **Check the connection.** On the HAProxy machine, `tailscale ping 100.x.y.z` should get an answer, using the controller's address.

5. **Connect the machine.** In the web interface, go to Locations and choose "Connect a machine". Copy the hadeck program to the machine and run the command there, with the controller's Tailscale address in it:

       ./hadeck install agent 100.x.y.z:8444 TOKEN

   If you open the web interface at `https://100.x.y.z:8443`, the command already has the right address.

6. **Turn off key expiry** for these machines on the [Machines page](https://console.tailscale.com/admin/machines) of the Tailscale console. Otherwise they drop off the Tailscale network when their keys expire, after 180 days by default. HAProxy keeps running then, but you can't manage the machine, and it can't reach website servers through Tailscale, until you sign in again.

**A machine that's already connected** keeps using its old address. To switch it, change `address` in `/var/lib/hadeck-agent/agent.json` to `100.x.y.z:8444`, then run `systemctl restart hadeck-agent`, or `rc-service hadeck-agent restart` on Alpine.

**If you limit access in Tailscale**, allow the HAProxy machines to reach the controller on TCP port 8444. The controller never connects to them. With the tags `haproxy` and `hadeck` set up, that is this entry in `grants`:

    {"src": ["tag:haproxy"], "dst": ["tag:hadeck"], "ip": ["tcp:8444"]}

**Website servers can be reached through Tailscale too.** Install it on the server and use its `100.` address in the website's settings. The HAProxy machines serving that website must be allowed to reach it.

| Problem | Fix |
|---|---|
| `failed to connect to local tailscaled` | Run `systemctl enable --now tailscaled`. In an LXC, do step 1 first. |
| `tailscale ping` works, but joining times out | Check that a firewall or a Tailscale access rule isn't blocking port 8444 on the controller. |
| The join token was already used or has expired | Create a new command. Each works once, within an hour. |

## Updates

The Updates page updates the controller and then every machine, one at a time. HAProxy isn't restarted. A version that can't start, or an agent that can't reach its controller afterwards, is replaced by the previous version automatically, and the remaining machines are left alone.

New versions come from either:

- **GitHub releases.** Choose "Save and check now" on the Updates page once, and hadeck checks every day from then on. It never installs anything by itself. If you use a private fork, enter its name and a fine-grained token for that project only, with Contents set to read-only.
- **A release file**, `hadeck-VERSION.tar.gz`, added on the Updates page.

Either way, hadeck 0.9.0 and newer only accept a release that is signed with a key named in the running version's `signing.pub`. Older versions accept any release, so nothing changes until a machine runs 0.9.0.

### Publishing a version

This needs Docker, and [GitHub's command line tool](https://cli.github.com), signed in.

1. **Once: make a signing key** with `./release.sh key`. It keeps the private key in `.hadeck/signing.key` in your home directory, and adds the public one to `signing.pub`. Commit `signing.pub`, never the private key.
2. **Push a tag.** The workflow in `.github/workflows/release.yml` tests and builds the version, and keeps it as a draft that nobody is offered:

       git tag v0.9.0 && git push origin v0.9.0

3. **Sign and publish it** when the workflow is done, with `./release.sh 0.9.0`. It builds the same version on your computer, and stops if GitHub's programs aren't exactly the same.

**Back up the private key somewhere safe and offline.** Without it, no new version can be installed from the Updates page, and every machine has to be updated by hand. To have a second key, or replace one, add its public key to `signing.pub` and publish a version signed with the old key first.

If you use a fork, put your own public key in its `signing.pub`. Moving between a fork and the original takes installing the program by hand once.

Versions before 0.2.0 can't update themselves. Copy the new program over once and run `./hadeck install controller`, and `./hadeck install agent` on each machine. Containers are updated by replacing the image.

## Other places

| Where | How |
|---|---|
| Debian, Ubuntu, Alpine and other Linux with systemd or OpenRC | `hadeck install` as above |
| FreeBSD | `hadeck install` as above, with the `freebsd` program |
| Docker | `docker compose up -d`, or the image with `agent` as the command |
| Anywhere without a service manager | `hadeck controller`, or `hadeck join ADDRESS TOKEN` then `hadeck agent`, which runs HAProxy itself |
| HAProxy controlled some other way | `hadeck agent -reload-cmd "..." -check-cmd "... {file}"` |

What has been tested: see "Testing" below. The macOS, Windows, RISC-V and 32-bit Intel builds compile, but haven't been run.

## Ports

| Port | Purpose | Open to |
|---|---|---|
| 8443 | Web interface | You only. Never the internet. |
| 8444 | Agents connecting to the controller | Your HAProxy machines |
| 80, 443 | Websites | Visitors |
| 443, UDP | Websites over [HTTP/3](#http3), if you turn it on | Visitors |
| Any you choose | Services | Whoever uses them |

## Databases and other TCP services

The Services page passes a TCP port on to your servers, for things that aren't websites: databases, mail, SSH and so on. Each service has its own port at the locations you choose. Connections are passed on unchanged, including any encryption.

- **Open the port** in the machine's firewall. In Docker, also add it to the container's `ports`.
- **List who may connect** if the service is private. Without a list, anyone who can reach the machine can connect to the port.
- **Check that the servers accept connections from the HAProxy machines.** That's the address they see, unless you turn on "Tell the servers each visitor's address" and set the servers up for the PROXY protocol.
- **MySQL and MariaDB** can block a machine after many connections that never sign in, which is how servers are checked. Create a database user for the checks and add `option mysql-check user NAME` under "Extra HAProxy directives".

UDP and ranges of ports aren't supported.

## Servers at different locations

Private addresses such as `192.168.1.20` only work at the location they belong to. On the page of a website or service that is set up at several locations, "Used by" next to each server says which location uses it.

- **Only one location:** that location's machines send visitors to the server and check it. The other locations leave it out completely.
- **Every location:** all of them use and check it, so each must be able to reach it, for example through Tailscale. This is the setting for servers added before there was a choice.

A server is down when the machines that use it are connected to hadeck but can't reach it. If they aren't connected themselves, its status is unknown. Email alerts follow the same rule. Every location needs at least one server it can use.

Before you go back to hadeck 0.7.0 or older, remember that it ignores this setting, and uses every server at every location after the next apply.

## Shared address

Two or more machines at one location can share an extra IP address. One of them has it, and another takes it over within seconds if that machine stops, or if HAProxy on it does. Visitors only need to know the shared address.

1. **Install keepalived** on every machine at the location, for example with `apt install keepalived`. The Docker image includes it.
2. **Choose a free IPv4 address** in the machines' own network, outside the range your router hands out.
3. **Enter it** under "Shared address" in the location's settings, then apply.
4. **Point your DNS or port forwarding at it.** The Locations page shows which machine has it.

- The address stays where it is when the first machine comes back, so visitors aren't interrupted a second time.
- Connections that are open during a takeover are cut, and have to be made again.
- Put the machines on different hardware. Two containers on one host both stop with it.
- It protects against losing a HAProxy machine, not the servers behind it or the whole location. For that, see [Switching to another location](#switching-to-another-location).
- The machines find each other by VRRP (IP protocol 112, to 224.0.0.18). Firewalls between them must let it through, and most cloud providers don't.
- If something else on the network uses keepalived or VRRP, its virtual router ID must differ from the last number of the shared address.
- In Docker, the container needs `--cap-add NET_ADMIN` and the host's network (`--network host`).
- Clear the shared address and apply before you go back to hadeck 0.4.0 or older, which doesn't know about it. Otherwise no machine keeps it.
- hadeck writes `/etc/keepalived/keepalived.conf`, and doesn't touch one it didn't write.

It needs Linux with systemd or OpenRC, or the Docker image.

## Switching to another location

A website that is set up at two locations can move to the second one by itself when the first stops answering. Machines at the backup location open the website through the main location's public address every 10 seconds. After about a minute without an answer, they point the website's DNS records at Cloudflare to their own location. They don't need the controller for that, so it also works when the controller is at the location that failed.

hadeck doesn't copy websites or their data. The servers at the backup location must be ready to take over.

1. **Add the website to both locations**, and check that it works at each.
2. **Enter each location's public address** in the location's settings. That is the address visitors on the internet reach it at, on ports 80 and 443.
3. **Create a separate Cloudflare API token** with Zone: Read and DNS: Edit, for only the domains that use failover, and enter it under "Failover" in Settings. It is stored on the machines at backup locations, which is why it shouldn't be the token used for certificates.
4. **At Cloudflare, give each domain one A record** that points at the main location's public address. Set its TTL to 1 minute, or visitors keep going to the old address for as long as the TTL says.
5. **Choose the main and the backup location** under "If a location fails" on the website's page, then apply.

- **It switches** when the main location gives no answer or a server error (5xx) for about a minute. A password prompt, a redirect or "not found" count as working. A certificate that browsers would refuse counts as no answer, so a website with a self-signed certificate can't use failover. The website's health check page is the one that's opened, if it has one.
- **It doesn't switch** if the backup machines can't reach Cloudflare, since the trouble may be their own connection, or if the website doesn't work at the backup location either, which includes a certificate there that browsers would refuse.
- **It switches back** once the main location has worked for 5 minutes. For websites that store data, choose "Stay at the backup location until I switch back", and use the button on the website's page when the data is back where it belongs.
- **An email** says when a website switched and when it's back, if email alerts are on. The controller sends it, so none arrives while the controller is down or cut off, for example at the location that failed. The switch still happens.
- **If only the connection between the two locations breaks**, the backup location takes over although visitors could still reach the main one. Both then serve the website for a while. For websites that store data, plan for that.
- **Records are only ever changed between the two public addresses.** A record that points anywhere else is left alone, and reported.
- **IPv6 (AAAA) records** are switched too if both locations have a public IPv6 address in their settings. Otherwise remove them, or visitors with IPv6 stay at the main location.
- **Open connections aren't moved**, and visitors follow as their DNS catches up, usually within a few minutes.
- Every machine needs hadeck 0.7.0 or newer. Before you go back to an older version, turn failover off and apply, because older versions ignore it.

## Protecting a website

Under "Who can visit" on a website's page:

- **Ask for a name and password.** The browser asks before showing anything, and the password isn't passed on to your server. Use it with HTTPS. Apps that sign in with an `Authorization` header of their own won't work behind it.
- **Limit how many requests each visitor can make.** Visitors over the limit get "Too many requests" (429), and wrong passwords count too. IPv6 visitors are counted by /64 network. Each machine counts separately, and applying changes starts the count again.
- **Ask for a client certificate.** Only browsers and devices that hold a certificate you issued get in. See [Client certificates](#client-certificates).
- **Only allow these addresses.**

If a proxy or CDN such as Cloudflare is in front, list its addresses under "Trusted proxies" in the location's settings. Otherwise all visitors share a few addresses, and one limit.

## Client certificates

A website can be closed to everyone except browsers and devices that hold a certificate from your own certificate authority. Unlike a password, nothing has to be typed, and it works for apps as well.

1. **Say which certificates to accept.** Under "Client certificates" in the location's settings, paste the certificate of each authority that signs your visitors' certificates, in PEM form. Never a private key.
2. **Turn on "Ask for a client certificate"** under "Who can visit" on the website's page. The website needs HTTPS.
3. **Apply.**

- Visitors without a certificate, or with one that has expired or comes from another authority, get "403 Forbidden" and never reach your servers.
- **The authorities belong to the location, not to the website.** Every website there that asks for a certificate accepts a certificate from any of them. Use different locations to keep groups of visitors apart.
- **Other websites aren't closed, but they are affected a little.** Client certificates are asked for when the connection is made, before HAProxy knows which website it is for. So while any website at a location asks for one, browsers that hold such a certificate offer it at every HTTPS website there. Visitors without one notice nothing, and only the websites that ask for it look at it.
- A certificate is accepted until it expires. To shut one out sooner, replace the authority: there are no revocation lists.
- Certificates for automatic HTTPS are still issued and renewed for these websites.
- Every machine at the location needs hadeck 0.7.0 or newer. hadeck won't go back to an older version while a website asks for client certificates, because that version would open it to everyone.

## HTTP/3

HTTP/3 is quicker for visitors on slow or unreliable connections, such as phones. Turn on "Also serve HTTPS websites over HTTP/3" in a location's settings, then apply. It covers every HTTPS website at the location.

- **Open the HTTPS port for UDP too**, usually 443, in firewalls and port forwarding, under the same number that visitors use. In Docker, add `"443:443/udp"` to the container's `ports`. If UDP doesn't get through, nothing breaks: browsers stay on HTTP/2.
- **It depends on how HAProxy was built on each machine.** HAProxy needs QUIC for it, and not every system's package has that. hadeck asks each machine's HAProxy, and the location's settings name the machines that can't and why. Those carry on with HTTP/2, the others serve HTTP/3, and websites work on all of them. Run `haproxy -vv` on a machine to see for yourself: the feature list has `+QUIC` or `-QUIC`.
- Where HAProxy has QUIC only through its compatibility layer for OpenSSL, hadeck turns that on (`limited-quic`). HTTP/3 works the same there, without 0-RTT.
- Browsers make their first visit over HTTP/2 and switch after HAProxy tells them HTTP/3 is there. They remember that for a day, and fall back by themselves if it stops working, for example after you turn it off.
- Everything under "Who can visit", the headers and your own pages work the same over HTTP/3.
- After HAProxy is upgraded or replaced on a machine, hadeck asks it again and updates that machine by itself.

## Headers

Under "Headers" on a website's page, set or remove headers without writing HAProxy directives:

- **On requests to your servers**, for example to send an API key the visitor doesn't have, or to remove a header your app shouldn't trust.
- **On answers to visitors**, for example to set `X-Frame-Options` or `Content-Security-Policy`, or to remove `Server`.

Setting a header replaces one that is already there. The value is sent exactly as typed, so `%` and `$` mean nothing special. The rules apply to every path of the website, and answers include HAProxy's own, such as the page for when your servers can't be reached. They don't apply to redirects, to the maintenance page, or to visitors turned away before they reach your servers, such as those who are over the request limit.

Headers from visitors with anything but letters, digits and `-` in their name, such as `X_Api_Key`, don't reach your servers, because many apps can't tell them from `X-Api-Key`. If an app needs them, add `option http-restrict-req-hdr-names preserve` under "Extra HAProxy directives". `X-Real-IP` and `Forwarded` are only passed on from trusted proxies.

`Host` has its own field, "Host name to send". `X-Forwarded-For` and the headers that say how a message is sent, such as `Content-Length` and `Connection`, can't be changed. For anything else, such as a value that depends on the request, use "Extra HAProxy directives".

## Your own maintenance and error pages

Under "Your own maintenance and error pages" on a website's page, paste the HTML for:

- **The maintenance page.** Visitors see it while the website's status is "Show a maintenance page". Without one, hadeck shows a short page of its own.
- **The page for when your servers can't be reached.** Visitors see it instead of HAProxy's own message when no server answers, with status 502, 503 or 504. Errors your servers send themselves are passed on as they are.

Each page is one file of up to 10,000 bytes, because HAProxy sends it from memory. Put styles in the page itself. Images and other files it links to must be kept somewhere else, since the website can't serve them while it's down. The pages are part of the configuration, so they go live when you apply.

## Two-factor sign-in

Under Settings, "Two-factor sign-in" makes signing in to hadeck also take a code from an authenticator app on your phone. One password otherwise controls every machine, so this is worth turning on.

- **Save the recovery codes** it shows. Each signs you in once without the phone.
- **Codes depend on the time.** The controller's clock may be up to half a minute off.
- **After five wrong codes** nobody can sign in for a minute, and longer each time it happens again. Only someone who already knows the password gets that far, so change it if this happens without you.
- **Lost the phone and the codes?** Run `hadeck reset-password` on the controller, which also turns this off.

Versions before 0.7.0 ignore it, and ask only for the password.

## Traffic and recent requests

The websites list shows how many requests each website had in the last hour. "Traffic and requests" on a website's page has graphs of requests, failures and response times for the last 24 hours and 7 days.

- Only requests passed on to your servers are counted, not redirects or visitors HAProxy turned away. "Failed" means a 5xx answer, including those HAProxy gives when no server can be reached.
- Response times are HAProxy's average over about the last 1,024 requests, so on a quiet website they change slowly.
- Traffic isn't recorded while the controller is down or a machine isn't connected to it, and a few seconds of it can be missed when you apply changes.

**Recent requests** lists the latest visits to a website, with their answers and what went wrong. It's off until you turn it on under "Recent requests" in a location's settings and apply, because it records visitors' addresses. Each machine keeps the latest 200 answered requests and 100 failed ones per website, in memory only, and sends them to the controller only when you open the page. What follows a `?` in an address isn't kept, since it can hold passwords and tokens. The list starts empty when hadeck restarts on the machine.

HAProxy sends these to the agent over UDP port 8405 on the machine itself. If you changed `-acme-listen`, it's that port. Turning this on also adds the website's ID and domain to each line of HAProxy's own log.

## Email alerts

Under Settings, "Email alerts" sends an email when:

- a server behind a website or service is down
- a machine isn't connected to the controller, or HAProxy isn't running on it
- a machine can't take the latest configuration, or its `haproxy.cfg` was changed outside hadeck
- a certificate couldn't be issued or renewed, or is about to expire
- no machine has the location's shared address, or several do at once
- a website switched to its backup location, which is reported at once, or failover can't work

Each problem is reported once, after it has lasted as long as you choose, and again when it's fixed. Problems that start together share an email. Changes to these settings take effect at once, without applying.

If you gave the agent its own reload command, it can't tell whether HAProxy is running, so that isn't reported.

Any mail server that accepts a user name and password over an encrypted connection works. For Cloudflare's, use `smtp.mx.cloudflare.net`, port 465, TLS, the user name `api_token`, and an API token as the password.

The controller sends the emails, so it can't report that it's down itself or has lost its internet connection. Watch its web interface, port 8443, from somewhere else if that matters to you.

## Good to know

- Website passwords are stored as bcrypt hashes with a low cost, because HAProxy checks them on every request. Use long ones that aren't used anywhere else. Ones set before 0.6.0 are SHA-512 hashes until you type them again. Versions before 0.6.0 don't accept the new ones. Remove them and apply before you go back to one of those versions, then enter them again. hadeck won't go back while a website still has one.
- The controller holds every private key, the Cloudflare tokens and the password for email alerts. Back up `/var/lib/hadeck` and protect it. Machines at a backup location hold the failover token, in `/var/lib/hadeck-agent/failover.json`.
- Releases must be signed with a key that isn't on GitHub, so a compromised GitHub account can't put a program on your machines through the Updates page. Programs you download and install by hand aren't checked.
- Agents do what the controller says, and they run as root to manage HAProxy. Whoever controls the controller controls those machines.
- hadeck owns `haproxy.cfg` on the machines it manages. An existing file is backed up to `/var/lib/hadeck-agent/backups` and only replaced after you confirm. For anything the forms don't cover, use "Extra HAProxy configuration" in a location's settings.
- Switching to another location works through DNS at Cloudflare. With another DNS provider, you switch by hand.
- Servers named only in `/etc/hosts` can be dropped after about 20 days without a reload. Use their IP address, or put the name in DNS.
- On SELinux systems such as Fedora and RHEL, HAProxy may be refused access to `/var/lib/hadeck-agent`. That hasn't been tested.
- Forgot the password? Run `hadeck reset-password` on the controller. Choosing the new one signs everyone else out.

## Testing

`test/run.sh` needs Docker and Node. It runs the unit tests against HAProxy 2.6, 3.0 and 3.4, and an end-to-end test with a controller and three machines, including certificates from a local authority. `test/services.sh` tests `hadeck install` and updates, including versions broken on purpose, on real systemd and OpenRC. `test/freebsd.sh` does the same on FreeBSD, in a virtual machine.

GitHub runs them all for every push to `main` and every pull request, the Linux ones on both 64-bit Intel/AMD and 64-bit ARM, and builds the programs, which can be downloaded from the run's page for 14 days.

## License

hadeck is available under the [MIT license](LICENSE). Its programs contain code from the Go project, under the license in [THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES). hadeck doesn't include HAProxy, which has its own license, but a Docker image built from the `Dockerfile` does.

HAProxy® is a registered trademark of HAProxy Technologies SAS, which is not affiliated with hadeck and does not endorse it.
