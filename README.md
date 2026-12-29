# App Sandbox

My personal fork of [App Sandbox](https://github.com/jamesstringer90/appsandbox) tested with Windows VMs only and a Windows machine. Don't expect updates. For everything else, see the [original README](https://github.com/jamesstringer90/appsandbox#readme).

## Firewall

When a VM on **NAT** connects to something new, a prompt shows the address, the program and what started it. Your answer applies to that VM until App Sandbox closes, or permanently if you pick **Always**. You can also set a VM to allow or block everything without asking. Other network types aren't filtered, and a NAT VM won't start if the firewall can't be set up.

Click **Firewall** in the toolbar to manage rules. A rule can cover one site, a whole domain (`*.example.com`) or a range of ports (`8000-8010`), for one VM or all of them. Rules for one VM override rules for all VMs. If two rules still conflict, the connection is blocked. Blocking a site also closes connections that are already open. You can undo changes until App Sandbox closes, or save a copy of your rules to restore later.

### Local connections

These are blocked until you add a rule:

| Connection | Rule to add | While Inspect is on |
|---|---|---|
| VM to a device on your network | **A device on your home network** | Off |
| VM to the host, such as a database | **This PC** | Off |
| Host to the VM | **From this PC** | Works, but isn't shown |
| Other devices to the VM | **From other devices** | Works, but isn't shown |

The firewall list shows the address to connect to. For the last two, also allow the port in the VM's own firewall.

Other devices connect through the host, so your network must be set to private in Windows. Anyone on your network or VPN can connect unless you list specific devices. Select the rule to see which devices have connected.

## Inspect

Inspect shows what a VM sends and receives, using [mitmproxy](https://mitmproxy.org). Firewall rules and prompts still apply, but blocking a site only stops new connections. Apps that reject mitmproxy's certificate won't connect.

## VM setup

Prompts can only show program names after you copy `tools/vm-helper` into the VM and run `setup.ps1` there as administrator.

To use Inspect as well, install mitmproxy on the host first. Then, for each VM:

1. Start the VM and turn Inspect on. This opens a folder with its setup files.
2. Copy `AppSandbox.conf` and `ca.cer` from that folder into `vm-helper` in the VM, along with the [WireGuard](https://download.wireguard.com/windows-client/) `.msi`.
3. Run `setup.ps1` as administrator, then turn Inspect on again.

> [!WARNING]
> Don't share a VM's setup files or use them in another VM. They contain its private key.

## Other changes

* Clipboard sharing is off by default
* The display closes before a VM powers off
* IPv6 is removed
* Nested virtualization is removed

## License

[MIT](LICENSE)
