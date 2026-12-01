# A1 Hunter

A1 Hunter tries to create an Oracle Cloud Always Free Arm VM (`VM.Standard.A1.Flex`) in your tenancy's home region. It waits when Oracle reports a capacity shortage and exits once the VM is running with a public IPv4 address.

## Install

Use an always-on Ubuntu or Debian host with Git, Bash, and Python 3.10 or newer. Systemd lets the installer start the hunter at boot. On a host without systemd, the installer prints the foreground command. An existing Ubuntu OCI Micro VM can run the hunter. Its boot disk counts toward the tenancy's storage allowance.

```bash
git clone https://github.com/daz-no/oracle.git a1-hunter
cd a1-hunter
./install.sh
```

Run the installer as your normal SSH user. It creates a virtual environment, guides you through OCI setup, and uses `sudo` when it needs to install the systemd service. At the SSH prompt, paste a **public** key from the computer you plan to log in from. If you choose to generate a key instead, the wizard shows where it is saved. Use that private key with `ssh -i` from the installation host, or transfer it securely to the computer you will use to log in.

Use `./install.sh --check-only` to configure and verify the account before starting the service. The check requires a user that can read tenancy-wide instance and volume usage and inspect the chosen image and network. If the check reports no usable subnet, open **Networking → Virtual cloud networks → Start VCN Wizard → Create VCN with Internet Connectivity** in the OCI Console. Use a public IPv4 subnet with an internet-gateway route and allow inbound TCP 22 from your SSH client's IPv4 CIDR. Rerun the installer after configuring the subnet.

## Check progress and connect

```bash
.venv/bin/python hunter.py status
sudo systemctl status oci-hunter
sudo journalctl -u oci-hunter -f
```

When OCI reports a running VM with a public IP, the SSH instructions and instance OCID appear in `.local/RESULT.txt`. Verify the SSH host fingerprint through a trusted OCI channel when connecting for the first time. A successful systemd run exits after the VM is ready, so the service can show `inactive (dead)` alongside a ready instance. If OCI has no free capacity, the enabled service keeps trying.

| Command | What it does |
| --- | --- |
| `.venv/bin/python hunter.py check` | Runs read-only OCI checks |
| `.venv/bin/python hunter.py setup` | Runs guided setup again |
| `.venv/bin/python hunter.py run` | Runs in the foreground on a host without systemd |
| `sudo systemctl stop oci-hunter` | Stops the background hunt for the current boot |
| `sudo systemctl restart oci-hunter` | Resumes the hunt or picks up edited settings |
| `./install.sh uninstall` | Removes the service and keeps local settings, keys, and state |

Stop the background service before running the wizard again or starting a foreground hunt.

## Settings and recovery

`setup` writes `.local/settings.ini`. The defaults are 2 OCPUs, 12 GB of memory, a 100 GB boot disk, Ubuntu 24.04, and about 30 seconds between launch attempts. OCI documents 2 OCPUs, 12 GB of memory and 200 GB of combined boot and block storage under the Always Free allowance. An explicitly sized boot disk must be at least 50 GB, and some images need more. Optional Telegram notifications use the bot token and chat ID you enter during setup. [OCI Always Free resources](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)

| Setting | What it controls |
| --- | --- |
| `display_name` | Instance name. Defaults to `a1-free`. |
| `ocpus`, `memory_in_gbs`, `boot_volume_gb` | VM size and boot disk. Setup adjusts its suggested values to the available allowance. |
| `os`, `os_version`, `image_id` | Automatic selection uses an A1-compatible Ubuntu or Oracle Linux platform image. Set `image_id` to choose a specific compatible image. |
| `compartment_id`, `availability_domains`, `subnet_id` | Placement. Defaults to `auto`. `availability_domains` accepts comma-separated OCI domain names. Set `subnet_id` to use a reachable public subnet in another compartment. |
| `oci_config_file`, `ssh_public_key` | OCI credentials file, and either an OpenSSH public key line or a path to its `.pub` file. |
| `retry_seconds` | Base delay between launch attempts. Minimum 10 seconds. |
| `telegram_bot_token`, `telegram_chat_id` | Optional Telegram credentials. Leave both blank to disable notifications. |

- Use one checkout and one hunter per tenancy, compartment, and VM name. A local lock serializes launches from that checkout. OCI retry tokens allow the hunter to resend the same request after a timeout without starting a second launch.
- Keep `.local/launch-state.json` through updates or reboots. It records a pending request or the instance OCID. If the token expires or a tracked VM goes missing, stop the service and reconcile the target name, tag, and OCID in the OCI Console. Only after confirming the previous request is resolved should you archive `launch-state.json` and `RESULT.txt`, edit the settings if needed, and restart.
- For API key errors, confirm the key under **OCI Profile → User settings → API keys** or rerun setup to generate a fresh one. Keep `.local/` out of Git. If you used the legacy bot, revoke its exposed OCI API key and start from a fresh clone after the history cleanup. Copy over only current, verified local settings and keys.
- If OCI reports a stopped instance, restart that instance in the console if you still want to use it. If a running VM has a public IP and SSH fails, verify the subnet rules permit your client, and use the private key corresponding to the public key you entered during setup.

## Development

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests
bash -n install.sh
```

The unit tests use mocked OCI responses and temporary local files.
