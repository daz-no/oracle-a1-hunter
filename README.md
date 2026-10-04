# A1 Hunter

Get Oracle Cloud's best free server, the **Always Free Arm VM (VM.Standard.A1.Flex)**, without refreshing the console for days.

Oracle's free Arm servers are usually "out of capacity". A1 Hunter keeps asking Oracle, politely and around the clock, until a slot opens, then creates the server for you and tells you how to log in. It is meant to run on a small always-on machine; Oracle's own free **VM.Standard.E2.1.Micro** server is perfect for that.

## What you get

Oracle's current Always Free Arm allowance is **2 OCPU, 12 GB RAM** in total (it used to be 4 / 24; Oracle lowered it in June 2026), plus up to 200 GB of disk shared by all your servers. A1 Hunter checks all of this for you and refuses settings Oracle would reject.

## Quick start (about 5 minutes of your time)

You need an Oracle Cloud account (free tier) and any always-on Linux machine. The free Micro server is ideal. Create one in the console if you don't have one, choosing Ubuntu.

1. **Log in to that machine** with SSH, then run:

   ```bash
   git clone https://github.com/daz-no/oracle.git a1-hunter
   cd a1-hunter
   ./install.sh
   ```

2. **Answer the questions.** The installer walks you through them: where to copy two IDs from the Oracle console, and one click to add a key. Most questions have a good default, so you can press Enter.

3. **That's it.** The hunter now runs in the background, survives reboots, and stops by itself once your server exists. You will see the `ssh` command in the log, and on Telegram if you enabled it.

Check progress any time:

```bash
.venv/bin/python hunter.py status     # is the server there yet? plus the last log lines
tail -f .local/hunter.log             # live log
```

When it is done, `.local/RESULT.txt` contains the login command, for example `ssh ubuntu@203.0.113.7`.

## Commands

| Command | What it does |
|---|---|
| `python3 hunter.py setup` | Guided setup. Safe to run again. |
| `python3 hunter.py check` | Verifies your credentials, quota, storage, network and image. **Launches nothing.** |
| `python3 hunter.py run` | Hunts until the server exists. This is what the background service runs. |
| `python3 hunter.py status` | Shows the server (if any) and the latest log lines. |
| `./install.sh uninstall` | Removes the background service (your settings stay). |

Inside `./install.sh`, use `.venv/bin/python hunter.py ...` instead of `python3 hunter.py ...`.

## Why it is safe to leave running

- **It cannot create two servers.** Only one hunter runs at a time, and the SDK's hidden retries are turned off. After a timeout it looks for the server it may have just created before trying again.
- **It checks before it tries.** Quota, free disk (your Micro's disk counts), home region and name clashes are verified up front, in plain English.
- **It tells apart "try again" from "give up".** Out of capacity, rate limits and network blips are retried (with backoff). Wrong credentials or a size Oracle won't allow stop it with a message saying what to fix. It never spins forever on an error that can't succeed.
- **It survives reboots and crashes.** It runs as a systemd service and restarts itself after a crash. After it succeeds, a restart just notices the server exists and exits.
- **It is gentle on Oracle.** One attempt about every 30 seconds, backing off when rate limited.

## Settings

`setup` writes `.local/settings.ini`. You rarely need to touch it:

| Setting | Default | Meaning |
|---|---|---|
| `display_name` | `a1-free` | Name of the server |
| `ocpus` / `memory_in_gbs` | `2` / `12` | Size (the free maximum) |
| `boot_volume_gb` | `100` | Disk size; must fit in the free 200 GB minus your other servers |
| `os` / `os_version` | `Canonical Ubuntu` / `24.04` | Operating system image; falls back to the newest if missing |
| `ssh_public_key` | (from setup) | The key text, or a path to a `.pub` file |
| `retry_seconds` | `30` | Time between attempts (minimum 10) |
| `telegram_bot_token`, `telegram_chat_id` | empty | Optional notifications: start, every 6 hours, and success |

The `compartment_id`, `availability_domains`, `image_id` and `subnet_id` settings stay at `auto`.

After editing, restart with `sudo systemctl restart oci-hunter`.

## Troubleshooting

Run `python3 hunter.py check` first. It names the problem and the fix.

| You see | What it means |
|---|---|
| `Oracle does not accept your API key` | The key from setup isn't added to your Oracle user yet (Profile > User settings > API keys), or was pasted incompletely. Run `setup` again. |
| `Your region is X but your HOME region is Y` | Free servers only work in your home region. Fix `region=` in `.local/oci_config`. |
| `boot_volume_gb is 100 but only N GB ... left` | Your other servers use the rest of the free 200 GB. Lower `boot_volume_gb`. |
| `No public network found` | Create a VCN with internet connectivity (console: Networking > Start VCN Wizard). Creating a server in the console once also does this. |
| `Out of host capacity` in the log | Normal! Oracle has no free slot right now. It keeps trying. This can take hours or days in busy regions. |
| `STOPPED` and the service isn't running | Read the message above it; it needs something from you. Fix it, then `sudo systemctl restart oci-hunter`. |

## Good to know

- **Idle servers can be reclaimed.** Oracle may reclaim an Always Free instance if CPU, network and memory (Arm) all stay below 20% for 7 days. Put the server to real use.
- **Create servers in your home region only.**
- **Never share or commit `.local/`.** It holds your API key. It is git-ignored, and `*.pem`, `config` and `settings.ini` are ignored as well.
- Source of the limits: [Oracle's Always Free resources page](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm).

## Development

```bash
pip install -r requirements.txt
python -m unittest discover -s tests
```

The tests use a fake Oracle client, so they need no account.
