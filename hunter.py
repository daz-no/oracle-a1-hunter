#!/usr/bin/env python3
"""A1 Hunter: grab an Oracle Cloud Always Free Arm server (VM.Standard.A1.Flex).

    python3 hunter.py setup    guided first-time setup (asks a few questions)
    python3 hunter.py check    verify everything; launches nothing
    python3 hunter.py run      keep trying until the server exists, then stop
    python3 hunter.py status   show the server (if it exists) and the latest log

Exit codes: 0 = done / nothing to do, 1 = unexpected error (safe to retry),
2 = a problem only you can fix (the message says what).
"""
import argparse
import configparser
import dataclasses
import getpass
import hashlib
import io
import ipaddress
import json
import logging
import logging.handlers
import math
import os
import random
import re
import sys
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path

try:
    import oci
    import requests
    from cryptography.hazmat.primitives import serialization
    from cryptography.exceptions import UnsupportedAlgorithm
except ImportError:
    sys.exit("Missing dependencies. Run ./install.sh (or: pip install -r requirements.txt).")

ROOT = Path(__file__).resolve().parent
LOCAL = ROOT / ".local"  # everything private lives here; it is git-ignored
SETTINGS_FILE = LOCAL / "settings.ini"
LOG_FILE = LOCAL / "hunter.log"
LOCK_FILE = LOCAL / "hunter.lock"
RESULT_FILE = LOCAL / "RESULT.txt"

SHAPE = "VM.Standard.A1.Flex"
# Always Free Arm allowance: 2 OCPU / 12 GB in total (docs.oracle.com, Always Free Resources).
FREE_OCPUS = 2
FREE_MEMORY_GB = 12
FREE_STORAGE_GB = 200  # boot + block volumes combined
MIN_BOOT_GB = 50
DEAD_STATES = ("TERMINATING", "TERMINATED")
HEARTBEAT_SECONDS = 6 * 3600
MAX_WAIT_SECONDS = 300

EXIT_OK, EXIT_UNEXPECTED, EXIT_FATAL = 0, 1, 2

log = logging.getLogger("hunter")
sleep = time.sleep  # indirection so tests can run without waiting

NETWORK_ERRORS = (
    oci.exceptions.RequestException,
    oci.exceptions.ConnectTimeout,
    requests.exceptions.RequestException,
    TimeoutError,
    ConnectionError,
)


class Fatal(Exception):
    """A problem retrying cannot fix. The message tells the user what to do."""


def write_private(path, data):
    """Replace a local file atomically after flushing the new contents to disk."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        if os.name == "posix":
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


def public_key(value):
    if "\n" in value or "\r" in value:
        raise ValueError("Expected a single public-key line")
    serialization.load_ssh_public_key(value.encode())
    return value


def validate_image_os(name):
    if not name or not ("ubuntu" in name.lower() or name.lower().startswith("oracle linux")):
        raise Fatal("Choose an Ubuntu or Oracle Linux image so the hunter can report the correct SSH login.")


# --------------------------------------------------------------------------- settings


@dataclasses.dataclass
class Settings:
    display_name: str = "a1-free"
    ocpus: int = FREE_OCPUS
    memory_in_gbs: int = FREE_MEMORY_GB
    boot_volume_gb: int = 100
    os: str = "Canonical Ubuntu"
    os_version: str = "24.04"
    ssh_public_key: str = ""  # the key text itself, or a path to a .pub file
    retry_seconds: int = 30
    oci_config_file: str = ".local/oci_config"
    compartment_id: str = "auto"
    availability_domains: str = "auto"
    image_id: str = "auto"
    subnet_id: str = "auto"
    telegram_bot_token: str = dataclasses.field(default="", repr=False)
    telegram_chat_id: str = ""

    ssh_key_text: str = dataclasses.field(default="", repr=False)  # resolved by validate()

    def validate(self):
        problems = []
        if not self.display_name.strip():
            problems.append("display_name must not be empty.")
        if not 1 <= self.ocpus <= FREE_OCPUS:
            problems.append(f"ocpus must be 1 to {FREE_OCPUS} (the Always Free Arm limit), not {self.ocpus}.")
        if not self.ocpus <= self.memory_in_gbs <= FREE_MEMORY_GB:
            problems.append(
                f"memory_in_gbs must be between {self.ocpus} and {FREE_MEMORY_GB} "
                f"(the Always Free Arm limit), not {self.memory_in_gbs}."
            )
        if not MIN_BOOT_GB <= self.boot_volume_gb <= FREE_STORAGE_GB:
            problems.append(f"boot_volume_gb must be between {MIN_BOOT_GB} and {FREE_STORAGE_GB}.")
        if self.retry_seconds < 10:
            problems.append("retry_seconds must be at least 10 (faster just gets you rate-limited).")
        if bool(self.telegram_bot_token) != bool(self.telegram_chat_id):
            problems.append("Provide both Telegram settings or leave both empty.")
        self.ssh_key_text = self._read_ssh_key(problems)
        if problems:
            raise Fatal("Fix these in .local/settings.ini (or run 'python3 hunter.py setup'):\n  - " + "\n  - ".join(problems))
        return self

    def _read_ssh_key(self, problems):
        value = self.ssh_public_key.strip()
        if not value:
            problems.append("ssh_public_key is empty. It is how you will log in to the server.")
            return ""
        try:
            if not value.startswith(("ssh-", "ecdsa-", "sk-")):
                value = resolve_path(value).read_text(encoding="utf-8").strip()
            return public_key(value)
        except (OSError, ValueError, UnsupportedAlgorithm):
            problems.append("ssh_public_key must be a valid OpenSSH public key line or a readable .pub file.")
            return ""


def resolve_path(value):
    path = Path(os.path.expanduser(value))
    return path if path.is_absolute() else ROOT / path


def load_settings(path=None):
    path = Path(path) if path is not None else SETTINGS_FILE
    # Full-line '#' comments are honoured (configparser default); inline stripping is OFF on
    # purpose so a '#' inside an SSH key's comment field is never truncated away.
    parser = configparser.ConfigParser(interpolation=None)
    try:
        with path.open(encoding="utf-8-sig") as source:
            parser.read_file(source)
    except FileNotFoundError:
        raise Fatal("No settings yet. Run: python3 hunter.py setup") from None
    except (configparser.Error, OSError, UnicodeError):
        raise Fatal(f"Cannot read {path}. Check its INI syntax and file permissions.") from None
    if "settings" not in parser:
        raise Fatal(f"{path} has no [settings] section. Run: python3 hunter.py setup")
    values, problems = {}, []
    for field in dataclasses.fields(Settings):
        if field.name == "ssh_key_text" or not parser.has_option("settings", field.name):
            continue
        raw = parser.get("settings", field.name).strip()
        try:
            values[field.name] = int(raw) if field.type is int else raw
        except ValueError:
            problems.append(f"{field.name} must be a whole number, not '{raw}'.")
    if problems:
        raise Fatal("Fix these in .local/settings.ini:\n  - " + "\n  - ".join(problems))
    return Settings(**values).validate()


# --------------------------------------------------------------------------- errors


def classify(e):
    """Sort an OCI ServiceError into: capacity | rate | transient | fatal."""
    message = (e.message or "").lower()
    if e.status == 429:
        return "rate"
    if e.code == "OutOfHostCapacity" or re.search(r"\bout of (?:host )?capacity\b", message):
        return "capacity"
    if e.code in ("LimitExceeded", "QuotaExceeded") or e.status in (400, 401, 403, 404):
        return "fatal"
    return "transient"  # 5xx, 409 and anything unfamiliar: just try again


def explain(e):
    """Turn an OCI error into something a person can act on."""
    detail = f"{e.status} {e.code}: {e.message}"
    if e.code in ("LimitExceeded", "QuotaExceeded"):
        return (
            f"Oracle says this account cannot have a server this big ({detail}). "
            f"Always Free allows {FREE_OCPUS} OCPU / {FREE_MEMORY_GB} GB of Arm in total; "
            "check that you are not already using it, and that you are on your home region."
        )
    if e.status == 401:
        return f"Oracle rejected your API key ({detail}). Run 'python3 hunter.py setup' to redo the credentials."
    if e.status in (403, 404):
        return (
            f"Oracle says that something does not exist or you may not use it ({detail}). "
            "Usually a wrong compartment/subnet/image ID in settings.ini; set them back to 'auto'."
        )
    if e.status == 400:
        return f"Oracle refused the request ({detail}). Run 'python3 hunter.py check' and read what it reports."
    return detail


# --------------------------------------------------------------------------- notifications


class Notifier:
    def __init__(self, settings):
        self.token, self.chat = settings.telegram_bot_token, settings.telegram_chat_id

    def send(self, text):
        log.info(text)
        if not (self.token and self.chat):
            return
        try:
            request = urllib.request.Request(
                f"https://api.telegram.org/bot{self.token}/sendMessage",
                data=json.dumps({"chat_id": self.chat, "text": text}).encode(),
                headers={"Content-Type": "application/json"},
            )
            urllib.request.urlopen(request, timeout=15).close()
        except Exception as e:  # The exception can contain the URL and bot token.
            log.warning("Telegram notification failed (%s).", type(e).__name__)


# --------------------------------------------------------------------------- Oracle Cloud


def load_oci_config(settings):
    path = resolve_path(settings.oci_config_file)
    if not path.is_file():
        raise Fatal(f"OCI credentials file not found: {path}. Run: python3 hunter.py setup")
    # Parsed by hand: the SDK's from_file() would look for a relative key_file in the current folder.
    parser = configparser.ConfigParser(interpolation=None)
    try:
        with path.open(encoding="utf-8-sig") as source:
            parser.read_file(source)
        config = dict(parser["DEFAULT"])
    except (configparser.Error, KeyError, OSError, UnicodeError):
        raise Fatal(f"Cannot read {path}. Check its INI syntax and file permissions.") from None
    key_file = Path(os.path.expanduser(config.get("key_file", "")))
    if not key_file.is_absolute():  # relative paths are relative to the config file
        key_file = path.parent / key_file
    config["key_file"] = str(key_file)
    if not key_file.is_file():
        raise Fatal(f"API private key not found: {key_file}. Run: python3 hunter.py setup")
    try:
        oci.config.validate_config(config)
    except oci.exceptions.InvalidConfig:
        raise Fatal(f"{path} is missing valid OCI credentials. Run: python3 hunter.py setup") from None
    return config


class Cloud:
    """Everything that talks to Oracle. Clients are injected so tests can fake them."""

    def __init__(self, settings, tenancy, user, region, compute, network, identity, blockstorage):
        self.s = settings
        self.tenancy, self.user, self.region = tenancy, user, region
        self.compartment = tenancy if settings.compartment_id == "auto" else settings.compartment_id
        self.compute, self.network, self.identity, self.blockstorage = compute, network, identity, blockstorage
        self.ads, self.image, self.subnet = [], None, None

    @classmethod
    def connect(cls, settings):
        config = load_oci_config(settings)
        kw = {"timeout": (10, 30), "retry_strategy": oci.retry.NoneRetryStrategy()}
        try:
            return cls(
                settings, config["tenancy"], config["user"], config["region"],
                oci.core.ComputeClient(config, **kw),
                oci.core.VirtualNetworkClient(config, **kw),
                oci.identity.IdentityClient(config, **kw),
                oci.core.BlockstorageClient(config, **kw),
            )
        except (oci.exceptions.InvalidPrivateKey, oci.exceptions.MissingPrivateKeyPassphrase, ValueError, OSError):
            raise Fatal("Cannot load the OCI signing key. Check the key file, passphrase, and region.") from None

    def _all(self, call, **kw):
        return oci.pagination.list_call_get_all_results(call, **kw).data

    def find_instance(self):
        """The live instance with our display name, or None. Raises if the name is taken by a non-A1."""
        found = self._all(self.compute.list_instances, compartment_id=self.compartment, display_name=self.s.display_name)
        live = [i for i in found if i.lifecycle_state not in DEAD_STATES]
        if not live:
            return None
        if live[0].shape != SHAPE:
            raise Fatal(f"An existing instance is already called '{self.s.display_name}' ({live[0].shape}). Pick another display_name.")
        return live[0]

    def verify_account(self):
        try:
            self.identity.get_user(self.user)
        except oci.exceptions.ServiceError as e:
            if e.status in (401, 404):
                raise Fatal(
                    "Oracle does not accept your API key. In the console open Profile > User settings > API keys and "
                    "make sure the key is added there, or run 'python3 hunter.py setup' to redo it."
                )
            raise
        subs = self.identity.list_region_subscriptions(self.tenancy).data
        home = next((r.region_name for r in subs if r.is_home_region), None)
        if not home:
            raise Fatal("Oracle did not report a home region for this tenancy. Check your region subscriptions.")
        if home != self.region:
            raise Fatal(
                f"Your region is {self.region} but your HOME region is {home}. Free servers can only be created in the "
                f"home region: set region={home} in your OCI config."
            )

    def usage(self):
        """What the account already uses: (a1_ocpus, a1_memory_gb, storage_gb, availability_domains)."""
        ads = [a.name for a in self.identity.list_availability_domains(self.tenancy).data]
        if not ads:
            raise Fatal("Oracle did not report any availability domains in your home region.")
        try:
            compartments = self._all(
                self.identity.list_compartments, compartment_id=self.tenancy,
                compartment_id_in_subtree=True, access_level="ANY", lifecycle_state="ACTIVE",
            )
            ids = dict.fromkeys([self.tenancy, self.compartment, *(c.id for c in compartments)])
            ocpus = memory = storage = 0
            for compartment_id in ids:
                a1 = [
                    i for i in self._all(self.compute.list_instances, compartment_id=compartment_id)
                    if i.shape == SHAPE and i.lifecycle_state != "TERMINATED"
                ]
                if any(not i.shape_config or i.shape_config.ocpus is None or i.shape_config.memory_in_gbs is None for i in a1):
                    raise Fatal("Oracle omitted the size of an existing A1 VM. Check your tenancy usage before retrying.")
                ocpus += sum(i.shape_config.ocpus for i in a1)
                memory += sum(i.shape_config.memory_in_gbs for i in a1)
                storage += sum(
                    v.size_in_gbs for v in self._all(self.blockstorage.list_volumes, compartment_id=compartment_id)
                    if v.lifecycle_state != "TERMINATED"
                )
                for ad in ads:
                    storage += sum(
                        v.size_in_gbs for v in self._all(
                            self.blockstorage.list_boot_volumes, availability_domain=ad, compartment_id=compartment_id,
                        ) if v.lifecycle_state != "TERMINATED"
                    )
        except oci.exceptions.ServiceError as e:
            if e.status in (403, 404):
                raise Fatal(
                    "Cannot verify tenancy-wide usage. Use an OCI user that can list compartments and inspect "
                    "instances, boot volumes and block volumes throughout the home region."
                ) from None
            raise
        return ocpus, memory, storage, ads

    def prepare(self):
        """Validate everything and resolve the 'auto' settings.

        Returns the existing instance if one is already there (nothing left to do), else None.
        """
        s = self.s
        self.verify_account()
        existing = self.find_instance()
        if existing:
            return existing

        used_ocpus, used_mem, used_gb, ads = self.usage()
        free_gb = FREE_STORAGE_GB - used_gb
        if used_ocpus + s.ocpus > FREE_OCPUS or used_mem + s.memory_in_gbs > FREE_MEMORY_GB:
            raise Fatal(
                f"Only {max(0, FREE_OCPUS - used_ocpus):g} OCPU / {max(0, FREE_MEMORY_GB - used_mem):g} GB of the free Arm allowance is left, "
                f"but settings ask for {s.ocpus} / {s.memory_in_gbs}. Lower them or remove an existing Arm server."
            )
        if s.boot_volume_gb > free_gb:
            remedy = (f"Use {MIN_BOOT_GB} to {free_gb} GB." if free_gb >= MIN_BOOT_GB else
                      f"Free up storage until at least {MIN_BOOT_GB} GB is available.")
            raise Fatal(
                f"boot_volume_gb is {s.boot_volume_gb} but only {max(0, free_gb)} GB of free storage is left. {remedy}"
            )

        self.image = self._pick_image()
        minimum = max(MIN_BOOT_GB, math.ceil((self.image.size_in_mbs or 0) / 1024))
        if s.boot_volume_gb < minimum:
            raise Fatal(f"The selected image requires at least {minimum} GB. Adjust boot_volume_gb or choose another image.")
        self.ads = self._pick_ads(ads)
        self.subnet = self._pick_subnet(self.ads)
        if self.subnet.availability_domain:
            self.ads = [self.subnet.availability_domain]
        log.info(f"[ok] Arm allowance: {used_ocpus:g}/{FREE_OCPUS} OCPU and {used_mem:g}/{FREE_MEMORY_GB} GB in use")
        log.info(f"[ok] Free storage: {free_gb} GB left of {FREE_STORAGE_GB} GB")
        log.info(f"[ok] Image: {self.image.display_name}")
        log.info(f"[ok] Network: {self.subnet.display_name}")
        log.info(f"[ok] Availability domain(s): {', '.join(self.ads)}")
        return None

    def _pick_subnet(self, ads):
        s = self.s
        if s.subnet_id != "auto":
            candidates = [self.network.get_subnet(s.subnet_id).data]
        else:
            candidates = self._all(self.network.list_subnets, compartment_id=self.compartment)
        for subnet in candidates:
            if (subnet.lifecycle_state == "AVAILABLE" and not subnet.prohibit_public_ip_on_vnic
                    and subnet.cidr_block and subnet.availability_domain in (None, *ads)
                    and self._has_internet_route(subnet) and self._allows_ssh(subnet)):
                return subnet
        raise Fatal(
            "No usable public subnet found for the selected availability domains. In the OCI Console go to "
            "Networking > Virtual cloud networks > Start VCN Wizard > Create VCN with Internet Connectivity. "
            "Use a public IPv4 subnet with an enabled internet gateway, a 0.0.0.0/0 route to it, and a TCP 22 "
            "ingress rule for your SSH client's IPv4 CIDR. Set subnet_id if it is in another compartment."
        )

    def _has_internet_route(self, subnet):
        table = self.network.get_route_table(subnet.route_table_id).data
        for rule in table.route_rules:
            gateway = rule.network_entity_id or ""
            if rule.destination == "0.0.0.0/0" and gateway.startswith("ocid1.internetgateway."):
                info = self.network.get_internet_gateway(gateway).data
                if info.is_enabled and info.lifecycle_state == "AVAILABLE":
                    return True
        return False

    def _allows_ssh(self, subnet):
        for security_list_id in subnet.security_list_ids:
            for rule in self.network.get_security_list(security_list_id).data.ingress_security_rules:
                if rule.source_type != "CIDR_BLOCK" or ipaddress.ip_network(rule.source, strict=False).version != 4:
                    continue
                if rule.protocol == "all" or (rule.protocol == "6" and (
                    not rule.tcp_options or not rule.tcp_options.destination_port_range
                    or rule.tcp_options.destination_port_range.min <= 22 <= rule.tcp_options.destination_port_range.max
                )):
                    return True
        return False

    def _pick_ads(self, all_ads):
        wanted = [a.strip() for a in self.s.availability_domains.split(",") if a.strip()]
        ads = all_ads if wanted == ["auto"] or not wanted else list(dict.fromkeys(wanted))
        unknown = set(ads) - set(all_ads)
        if unknown:
            raise Fatal(f"Unknown availability domain(s): {', '.join(sorted(unknown))}. Use the names reported by OCI or auto.")
        offering = []
        for ad in ads:
            shapes = self._all(self.compute.list_shapes, compartment_id=self.compartment, availability_domain=ad)
            if any(sh.shape == SHAPE for sh in shapes):
                offering.append(ad)
        if not offering:
            raise Fatal(f"OCI does not list {SHAPE} in the selected availability domains.")
        return offering

    def _pick_image(self):
        s = self.s
        if s.image_id != "auto":
            image = self.compute.get_image(s.image_id).data
            shapes = self._all(self.compute.list_image_shape_compatibility_entries, image_id=image.id)
            if image.lifecycle_state != "AVAILABLE" or not any(entry.shape == SHAPE for entry in shapes):
                raise Fatal("The selected image is unavailable or incompatible with VM.Standard.A1.Flex.")
            validate_image_os(image.operating_system)
            return image
        validate_image_os(s.os)
        for version in (s.os_version, None):  # fall back to the newest version of the OS
            query = dict(operating_system=s.os, shape=SHAPE, sort_by="TIMECREATED", sort_order="DESC")
            if version:
                query["operating_system_version"] = version
            images = self._all(self.compute.list_images, compartment_id=self.compartment, **query)
            images = [image for image in images if image.lifecycle_state == "AVAILABLE"
                      and image.compartment_id is None and image.listing_type in (None, "NONE")]
            if images:
                if version is None:
                    log.warning(f"No {s.os} {s.os_version} Arm image; using {images[0].display_name} instead.")
                return images[0]
        raise Fatal(f"No '{s.os}' Arm image exists in your region. Check the 'os' setting.")

    def launch(self, ad):
        s = self.s
        details = oci.core.models.LaunchInstanceDetails(
            availability_domain=ad,
            compartment_id=self.compartment,
            display_name=s.display_name,
            shape=SHAPE,
            shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(ocpus=s.ocpus, memory_in_gbs=s.memory_in_gbs),
            source_details=oci.core.models.InstanceSourceViaImageDetails(
                source_type="image", image_id=self.image.id, boot_volume_size_in_gbs=s.boot_volume_gb
            ),
            create_vnic_details=oci.core.models.CreateVnicDetails(assign_public_ip=True, subnet_id=self.subnet.id),
            metadata={"ssh_authorized_keys": s.ssh_key_text},
            availability_config=oci.core.models.LaunchInstanceAvailabilityConfigDetails(recovery_action="RESTORE_INSTANCE"),
        )
        # NoneRetryStrategy: a hidden SDK retry after a timeout could create a duplicate server.
        return self.compute.launch_instance(details, retry_strategy=oci.retry.NoneRetryStrategy()).data

    def public_ip(self, instance_id, tries=30):
        for _ in range(tries):
            try:
                for att in self.compute.list_vnic_attachments(self.compartment, instance_id=instance_id).data:
                    if att.lifecycle_state == "ATTACHED":
                        ip = self.network.get_vnic(att.vnic_id).data.public_ip
                        if ip:
                            return ip
            except (oci.exceptions.ServiceError,) + NETWORK_ERRORS:
                pass
            sleep(10)
        return None


# --------------------------------------------------------------------------- the hunt


def login_user(os_name):
    return "opc" if "oracle" in os_name.lower() else "ubuntu"


def finish(cloud, notifier, instance, attempts=None):
    ip = cloud.public_ip(instance.id)
    how = f"after {attempts} attempts " if attempts else ""
    user = login_user(cloud.s.os)
    if ip:
        text = f"SUCCESS: '{instance.display_name}' is {how}ready. Log in with: ssh {user}@{ip}"
    else:
        text = f"SUCCESS: '{instance.display_name}' was created {how}but has no IP yet; see the Oracle console."
    try:
        LOCAL.mkdir(parents=True, exist_ok=True)
        RESULT_FILE.write_text(text + f"\nInstance OCID: {instance.id}\n")
    except OSError:
        pass
    notifier.send(text)


def hunt(cloud, notifier):
    """Try to launch until it works. Returns the instance. Raises Fatal for unfixable errors."""
    base = wait = cloud.s.retry_seconds
    attempts, last_beat, reported = 0, time.monotonic(), set()
    while True:
        for ad in cloud.ads:
            attempts += 1
            try:
                instance = cloud.launch(ad)
                notifier.send(f"Capacity found in {ad}!")
                return instance, attempts
            except oci.exceptions.ServiceError as e:
                kind = classify(e)
                if kind == "fatal":
                    raise Fatal(explain(e))
                wait = min(wait * 2, MAX_WAIT_SECONDS) if kind == "rate" else base
                log.info(f"[{attempts}] {ad}: {e.status} {e.message}" + (f" (backing off to {wait}s)" if kind == "rate" else ""))
                if kind == "transient" and (e.code, e.status) not in reported:
                    reported.add((e.code, e.status))
                    notifier.send(f"Unexpected response from Oracle (still retrying): {e.status} {e.code} {e.message}")
            except NETWORK_ERRORS as e:
                wait = base
                log.info(f"[{attempts}] network problem: {e}")
                # The request may have reached Oracle even though we never saw the answer.
                try:
                    existing = cloud.find_instance()
                except (oci.exceptions.ServiceError,) + NETWORK_ERRORS:
                    existing = None
                if existing:
                    return existing, attempts
            sleep(wait + random.uniform(0, wait * 0.2))
        if time.monotonic() - last_beat > HEARTBEAT_SECONDS:
            notifier.send(f"Still trying: {attempts} attempts so far. Nothing to do on your side.")
            last_beat = time.monotonic()


def with_network_retries(fn, base=30):
    """Call fn(), waiting out network blips (e.g. right after a reboot). Anything else propagates."""
    while True:
        try:
            return fn()
        except NETWORK_ERRORS as e:
            log.warning(f"Cannot reach Oracle ({e}); retrying in {base}s")
        except oci.exceptions.ServiceError as e:
            if classify(e) == "fatal":
                raise Fatal(explain(e))
            log.warning(f"Oracle replied {e.status} {e.code}; retrying in {base}s")
        sleep(base)


def acquire_lock():
    """One hunter at a time, or two could each create a server."""
    try:
        import fcntl
    except ImportError:  # Windows: no lock, run it once
        return None
    LOCAL.mkdir(parents=True, exist_ok=True)
    handle = open(LOCK_FILE, "w")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise Fatal("Another hunter is already running (check: systemctl status oci-hunter). Not starting a second one.")
    return handle


# --------------------------------------------------------------------------- commands


def cmd_check(args):
    settings = load_settings()
    cloud = Cloud.connect(settings)
    existing = cloud.prepare()
    if existing:
        print(f"\nThe server '{existing.display_name}' already exists ({existing.lifecycle_state}). Nothing to do.")
    else:
        print("\nEverything checks out. Start the hunt with: python3 hunter.py run  (or ./install.sh to run it as a service)")
    return EXIT_OK


def cmd_run(args):
    settings = load_settings()
    notifier = Notifier(settings)
    lock = acquire_lock()  # noqa: F841  (held until exit)
    cloud = Cloud.connect(settings)
    existing = with_network_retries(cloud.prepare)
    if existing:
        log.info("The server already exists; nothing to do.")
        finish(cloud, notifier, existing)
        return EXIT_OK
    notifier.send(
        f"Hunting for {SHAPE}: {settings.ocpus} OCPU / {settings.memory_in_gbs} GB RAM / {settings.boot_volume_gb} GB disk. "
        f"Trying every ~{settings.retry_seconds}s. I will tell you when it is done."
    )
    instance, attempts = hunt(cloud, notifier)
    finish(cloud, notifier, instance, attempts)
    return EXIT_OK


def cmd_status(args):
    settings = load_settings()
    cloud = Cloud.connect(settings)
    existing = with_network_retries(cloud.find_instance)
    if existing:
        ip = cloud.public_ip(existing.id, tries=1)
        print(f"Server '{existing.display_name}': {existing.lifecycle_state}, IP {ip or 'not assigned yet'}")
        if ip:
            print(f"Log in with: ssh {login_user(settings.os)}@{ip}")
    else:
        print(f"No server called '{settings.display_name}' yet; the hunter is still working on it (or not running).")
    if LOG_FILE.is_file():
        print("\nLatest log lines:")
        print("".join(LOG_FILE.read_text(errors="replace").splitlines(keepends=True)[-6:]), end="")
    return EXIT_OK


# --------------------------------------------------------------------------- setup wizard


def ask(question, default=None, check=None, *, secret=False):
    if not sys.stdin.isatty():
        raise Fatal("'setup' asks questions, so run it in a terminal.")
    while True:
        prompt = f"{question}" + (f" [{default}]" if default not in (None, "") else "") + ": "
        answer = (getpass.getpass(prompt) if secret else input(prompt)).strip()
        answer = answer or (default or "")
        problem = check(answer) if check else None
        if not problem:
            return answer
        print(f"  ! {problem}")


def ask_yes(question, default=False):
    answer = ask(f"{question} ({'Y/n' if default else 'y/N'})", "").lower()
    return default if not answer else answer.startswith("y")


def must_start_with(prefix, label):
    return lambda v: None if v.startswith(prefix) else f"That does not look like {label} (it starts with '{prefix}')."


def make_api_key(directory, filename="oci_api_key.pem"):
    """Create an Oracle API key pair; return (private_path, public_pem, fingerprint)."""
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import rsa

    private_path = directory / filename
    if private_path.exists():
        key = ser.load_pem_private_key(private_path.read_bytes(), password=None)
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        write_private(private_path, key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL, ser.NoEncryption()))
    public = key.public_key()
    der = public.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
    digest = hashlib.md5(der, usedforsecurity=False).hexdigest()
    fingerprint = ":".join(digest[i : i + 2] for i in range(0, 32, 2))
    pem = public.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode()
    return private_path, pem, fingerprint


def make_ssh_key(directory):
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ed25519

    private_path = directory / "a1_ssh_key"
    if private_path.exists():
        key = ser.load_ssh_private_key(private_path.read_bytes(), password=None)
    else:
        key = ed25519.Ed25519PrivateKey.generate()
        write_private(private_path, key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()))
    public = key.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode()
    write_private(private_path.with_suffix(".pub"), (public + "\n").encode())
    return private_path, public


def config_reference(path):
    return str(path.relative_to(ROOT) if path.is_relative_to(ROOT) else path)


def setup_credentials(current):
    """Select existing credentials or authenticate with a staged config."""
    default_config = Path.home() / ".oci" / "config"
    mine = LOCAL / "oci_config"
    pending = LOCAL / "oci_config.pending"
    choices = [(mine, "your saved Oracle credentials"), (default_config, "the Oracle CLI credentials in ~/.oci/config")]
    if current:
        current_path = resolve_path(current.oci_config_file)
        choices = [(current_path, "the current configuration"), *((p, label) for p, label in choices if p != current_path)]
    for path, label in choices:
        if path.is_file() and ask_yes(f"Found {label}. Use them?", default=True):
            return path

    settings = Settings(oci_config_file=config_reference(pending))
    if pending.is_file() and ask_yes("Resume registration of the API key from the previous setup?", default=True):
        config = load_oci_config(settings)
        key_path = Path(config["key_file"])
        _, public_pem, fingerprint = make_api_key(key_path.parent, key_path.name)
        if fingerprint != config["fingerprint"]:
            raise Fatal("The staged OCI key changed. Rerun setup and start a fresh key registration.")
    else:
        print(
            "\nConnect to your Oracle account at https://cloud.oracle.com.\n"
            "  - Profile > User settings: copy your User OCID.\n"
            "  - Profile > Tenancy: copy the Tenancy OCID and the Home region identifier.\n"
        )
        user = ask("User OCID", check=must_start_with("ocid1.user.", "a user OCID"))
        tenancy = ask("Tenancy OCID", check=must_start_with("ocid1.tenancy.", "a tenancy OCID"))
        region = ask(
            "Home region identifier (e.g. ap-mumbai-1)",
            check=lambda v: None if re.fullmatch(r"[a-z]+-[a-z0-9-]+-\d+", v) else "Use the identifier form, like us-ashburn-1.",
        )
        key_path, public_pem, fingerprint = make_api_key(LOCAL, f"oci_api_key-{uuid.uuid4().hex}.pem")
        config = {"user": user, "tenancy": tenancy, "region": region, "fingerprint": fingerprint, "key_file": key_path.name}
        write_private(pending, ini_bytes("DEFAULT", config))

    print(
        "\nRegister this API key with Oracle if you haven't already:\n"
        "  Profile icon > 'User settings' > 'Tokens and keys' (or 'API keys') > 'Add API key' >\n"
        "  'Paste a public key' > paste everything between the lines below > 'Add'.\n"
        "  (If a configuration-file preview appears, ignore it; the tool already has it.)\n"
    )
    print(public_pem)
    while True:
        ask("Press Enter once you have added the key")
        try:
            cloud = Cloud.connect(settings)
            cloud.verify_account()
            print("  [ok] Oracle accepted the key.")
            return pending
        except Fatal as e:
            if not str(e).startswith("Oracle does not accept your API key"):
                raise
            print("  Oracle did not accept the key. Check the User OCID and confirm the public key was added.")
        except oci.exceptions.ServiceError as e:
            if classify(e) == "fatal":
                raise Fatal(explain(e)) from None
            print(f"  Oracle said {e.status} {e.code}. Try again when ready.")
        except NETWORK_ERRORS:
            print("  Cannot reach Oracle. Check your connection and try again.")


def ini_bytes(section, values):
    parser = configparser.ConfigParser(interpolation=None)
    parser[section] = {key: str(value) for key, value in values.items()}
    output = io.StringIO()
    parser.write(output)
    return output.getvalue().encode("utf-8")


def cmd_setup(args):
    if not sys.stdin.isatty():
        raise Fatal("Run setup in an interactive terminal.")
    print("A1 Hunter setup. Press Ctrl+C to quit at any time.\n")
    if SETTINGS_FILE.is_file() and not ask_yes("Settings already exist. Redo them?", default=False):
        return cmd_check(args)

    try:
        current = load_settings() if SETTINGS_FILE.is_file() else None
    except Fatal:
        current = None
    config_path = setup_credentials(current)
    base = dataclasses.replace(current or Settings(), oci_config_file=config_reference(config_path))
    base.display_name = ask("Server name", base.display_name)
    cloud = Cloud.connect(base)
    cloud.verify_account()
    if not cloud.find_instance():
        used_ocpus, used_mem, used_gb, _ = cloud.usage()
        left_ocpus = math.floor(FREE_OCPUS - used_ocpus)
        left_mem = math.floor(FREE_MEMORY_GB - used_mem)
        left_gb = FREE_STORAGE_GB - used_gb
        if min(left_ocpus, left_mem) < 1:
            raise Fatal("There is no free Arm allowance left for a new VM. Check existing Arm servers in the tenancy.")
        image = cloud._pick_image()
        minimum = max(MIN_BOOT_GB, math.ceil((image.size_in_mbs or 0) / 1024))
        if left_gb < minimum:
            raise Fatal(f"Only {max(0, left_gb)} GB of free storage is left. This image requires at least {minimum} GB.")

        print(f"\nFree allowance left: {left_ocpus} OCPU, {left_mem} GB RAM, {left_gb} GB disk.")
        base.ocpus = ask_size("OCPUs", base.ocpus, 1, min(left_ocpus, left_mem))
        base.memory_in_gbs = ask_size("RAM in GB", base.memory_in_gbs, base.ocpus, left_mem)
        base.boot_volume_gb = ask_size("Disk in GB", base.boot_volume_gb, minimum, left_gb)

    print(
        "\nStep 3 of 3: how you will log in\n"
        "  Paste your SSH PUBLIC key (one line starting with ssh-, from the id_*.pub file on your own computer),\n"
        "  or just press Enter and I will create a key pair for you."
    )
    if not base.ssh_public_key or not ask_yes("Keep your configured SSH public key?", default=True):
        base.ssh_public_key = ask("SSH public key (Enter to use a key generated here)", check=check_ssh_input)
        if not base.ssh_public_key:
            private_path, base.ssh_public_key = make_ssh_key(LOCAL)
            print(f"  Use {private_path} with ssh -i on this host. Keep that private key safe.")

    if ask_yes("Enable Telegram notifications?", default=bool(base.telegram_bot_token)):
        if not base.telegram_bot_token or not ask_yes("Keep your saved Telegram credentials?", default=True):
            print("  Create a bot with @BotFather, send it a message, then obtain your Telegram chat ID.")
            base.telegram_bot_token = ask("Bot token", check=required_input, secret=True)
            base.telegram_chat_id = ask("Your chat ID", check=required_input)
    else:
        base.telegram_bot_token = base.telegram_chat_id = ""

    base.validate()
    existing = cloud.prepare()
    pending = LOCAL / "oci_config.pending"
    if config_path == pending:
        destination = LOCAL / "oci_config"
        if destination.exists() and destination.read_bytes() != pending.read_bytes():
            key_name = Path(load_oci_config(base)["key_file"]).stem
            destination = LOCAL / f"oci_config-{key_name.removeprefix('oci_api_key-')}"
        write_private(destination, pending.read_bytes())
        base.oci_config_file = config_reference(destination)
    values = dataclasses.asdict(base)
    del values["ssh_key_text"]
    write_private(SETTINGS_FILE, ini_bytes("settings", values))
    if config_path == pending:
        pending.unlink(missing_ok=True)
    print("\nSettings saved. Preflight passed.")
    if existing:
        print(f"The server '{existing.display_name}' already exists ({existing.lifecycle_state}).")
    return EXIT_OK


def ask_size(label, current, minimum, maximum):
    return int(ask(
        label, str(min(max(current, minimum), maximum)),
        lambda value: None if re.fullmatch(r"[0-9]{1,3}", value) and minimum <= int(value) <= maximum
        else f"Pick {minimum} to {maximum}.",
    ))


def check_ssh_input(value):
    if value:
        try:
            public_key(value)
        except (ValueError, UnsupportedAlgorithm):
            return "Paste a valid OpenSSH public key line from your .pub file."


def required_input(value):
    return None if value else "This field is required."


# --------------------------------------------------------------------------- entry point


def configure_logging(to_file):
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%H:%M:%S") if to_file else logging.Formatter("%(message)s"))
    root.addHandler(console)
    if to_file:
        LOCAL.mkdir(parents=True, exist_ok=True)
        rotating = logging.handlers.RotatingFileHandler(LOG_FILE, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        rotating.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        root.addHandler(rotating)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Grab an Oracle Cloud Always Free Arm server.")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, fn, text in (
        ("setup", cmd_setup, "guided first-time setup"),
        ("check", cmd_check, "verify everything without launching"),
        ("run", cmd_run, "keep trying until the server exists"),
        ("status", cmd_status, "show the server and the latest log"),
    ):
        sub.add_parser(name, help=text).set_defaults(fn=fn)
    args = parser.parse_args(argv)

    configure_logging(to_file=args.command == "run")
    try:
        return args.fn(args)
    except Fatal as e:
        log.error(f"\nSTOPPED: {e}")
        return EXIT_FATAL
    except oci.exceptions.ServiceError as e:
        log.error(f"\nSTOPPED: {explain(e)}")
        return EXIT_FATAL if classify(e) == "fatal" else EXIT_UNEXPECTED
    except NETWORK_ERRORS as e:
        log.error(f"\nCannot reach Oracle ({e}). Check this machine's internet connection and try again.")
        return EXIT_UNEXPECTED
    except KeyboardInterrupt:
        print("\nStopped.")
        return 130
    except Exception:
        log.exception("Unexpected error")
        return EXIT_UNEXPECTED


if __name__ == "__main__":
    sys.exit(main())
