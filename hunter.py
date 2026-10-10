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
import dataclasses
import hashlib
import json
import logging
import logging.handlers
import os
import random
import re
import sys
import time
import urllib.request
from pathlib import Path

try:
    import oci
    import requests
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
MIN_BOOT_GB = 47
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
    telegram_bot_token: str = ""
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
        self.ssh_key_text = self._read_ssh_key(problems)
        if problems:
            raise Fatal("Fix these in .local/settings.ini (or run 'python3 hunter.py setup'):\n  - " + "\n  - ".join(problems))
        return self

    def _read_ssh_key(self, problems):
        value = self.ssh_public_key.strip()
        if not value:
            problems.append("ssh_public_key is empty. It is how you will log in to the server.")
            return ""
        if not value.startswith(("ssh-", "ecdsa-", "sk-")):
            path = resolve_path(value)
            if not path.is_file():
                problems.append(f"ssh_public_key is neither a public key nor an existing file: {value}")
                return ""
            value = path.read_text().strip()
        if "PRIVATE KEY" in value or "\n" in value or not value.startswith(("ssh-", "ecdsa-", "sk-")):
            problems.append("ssh_public_key must be the single-line PUBLIC key (the id_*.pub file), never the private key.")
            return ""
        return value


def resolve_path(value):
    path = Path(os.path.expanduser(value))
    return path if path.is_absolute() else ROOT / path


def load_settings(path=SETTINGS_FILE):
    import configparser

    if not Path(path).is_file():
        raise Fatal("No settings yet. Run: python3 hunter.py setup")
    # Full-line '#' comments are honoured (configparser default); inline stripping is OFF on
    # purpose so a '#' inside an SSH key's comment field is never truncated away.
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(path, encoding="utf-8")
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
    if "capacity" in message:
        return "capacity"
    if e.code == "LimitExceeded" or e.status in (400, 401, 403, 404):
        return "fatal"
    return "transient"  # 5xx, 409 and anything unfamiliar: just try again


def explain(e):
    """Turn an OCI error into something a person can act on."""
    detail = f"{e.status} {e.code}: {e.message}"
    if e.code == "LimitExceeded":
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
        except Exception as e:  # a failed notification must never stop the hunt
            log.warning(f"(Telegram notification failed: {e})")


# --------------------------------------------------------------------------- Oracle Cloud


def load_oci_config(settings):
    path = resolve_path(settings.oci_config_file)
    if not path.is_file():
        raise Fatal(f"OCI credentials file not found: {path}. Run: python3 hunter.py setup")
    import configparser

    # Parsed by hand: the SDK's from_file() would look for a relative key_file in the current folder.
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read(path, encoding="utf-8")
        config = dict(parser["DEFAULT"])
    except (configparser.Error, KeyError, OSError) as e:
        raise Fatal(f"Cannot read {path}: {e}. Run: python3 hunter.py setup")
    key_file = Path(os.path.expanduser(config.get("key_file", "")))
    if not key_file.is_absolute():  # relative paths are relative to the config file
        key_file = path.parent / key_file
    config["key_file"] = str(key_file)
    if not key_file.is_file():
        raise Fatal(f"API private key not found: {key_file}. Run: python3 hunter.py setup")
    try:
        oci.config.validate_config(config)
    except oci.exceptions.InvalidConfig as e:
        raise Fatal(f"{path} is not valid ({e}). Run: python3 hunter.py setup")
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
        kw = {"timeout": (10, 60)}
        return cls(
            settings,
            config["tenancy"],
            config["user"],
            config.get("region"),
            oci.core.ComputeClient(config, **kw),
            oci.core.VirtualNetworkClient(config, **kw),
            oci.identity.IdentityClient(config, **kw),
            oci.core.BlockstorageClient(config, **kw),
        )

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
        if home and self.region and home != self.region:
            raise Fatal(
                f"Your region is {self.region} but your HOME region is {home}. Free servers can only be created in the "
                f"home region: set region={home} in .local/oci_config."
            )

    def usage(self):
        """What the account already uses: (a1_ocpus, a1_memory_gb, storage_gb, availability_domains)."""
        instances = self._all(self.compute.list_instances, compartment_id=self.compartment)
        a1 = [i for i in instances if i.shape == SHAPE and i.lifecycle_state not in DEAD_STATES]
        ocpus = sum(int(i.shape_config.ocpus) for i in a1 if i.shape_config)
        memory = sum(int(i.shape_config.memory_in_gbs) for i in a1 if i.shape_config)
        ads = [a.name for a in self.identity.list_availability_domains(self.tenancy).data]
        storage = sum(
            v.size_in_gbs
            for v in self._all(self.blockstorage.list_volumes, compartment_id=self.compartment)
            if v.lifecycle_state not in DEAD_STATES
        )
        for ad in ads:
            storage += sum(
                v.size_in_gbs
                for v in self._all(self.blockstorage.list_boot_volumes, availability_domain=ad, compartment_id=self.compartment)
                if v.lifecycle_state not in DEAD_STATES
            )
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
        log.info(f"[ok] Arm allowance: {used_ocpus}/{FREE_OCPUS} OCPU and {used_mem}/{FREE_MEMORY_GB} GB in use")
        log.info(f"[ok] Free storage: {free_gb} GB left of {FREE_STORAGE_GB} GB")
        if used_ocpus + s.ocpus > FREE_OCPUS or used_mem + s.memory_in_gbs > FREE_MEMORY_GB:
            raise Fatal(
                f"Only {FREE_OCPUS - used_ocpus} OCPU / {FREE_MEMORY_GB - used_mem} GB of the free Arm allowance is left, "
                f"but settings ask for {s.ocpus} / {s.memory_in_gbs}. Lower them or remove an existing Arm server."
            )
        if s.boot_volume_gb > free_gb:
            raise Fatal(
                f"boot_volume_gb is {s.boot_volume_gb} but only {free_gb} GB of free storage is left "
                f"(your other servers use the rest). Set boot_volume_gb to {max(free_gb, MIN_BOOT_GB)} or less."
            )

        self.subnet = self._pick_subnet()
        self.ads = self._pick_ads(ads)
        self.image = self._pick_image()
        log.info(f"[ok] Image: {self.image.display_name}")
        log.info(f"[ok] Network: {self.subnet.display_name}")
        log.info(f"[ok] Availability domain(s): {', '.join(self.ads)}")
        return None

    def _pick_subnet(self):
        s = self.s
        if s.subnet_id != "auto":
            subnet = self.network.get_subnet(s.subnet_id).data
        else:
            subnets = self._all(self.network.list_subnets, compartment_id=self.compartment)
            public = [x for x in subnets if x.lifecycle_state == "AVAILABLE" and not x.prohibit_public_ip_on_vnic]
            if not public:
                raise Fatal(
                    "No public network found. In the console create a VCN with a public subnet "
                    "(Networking > Virtual cloud networks > Start VCN Wizard > 'Create VCN with Internet Connectivity')."
                )
            # Favour a subnet that can actually reach the internet, so the server is reachable.
            public.sort(key=lambda x: 0 if self._reaches_internet(x) else 1)
            subnet = public[0]
        if not self._reaches_internet(subnet):
            log.warning(
                "The chosen network has no route to the internet (no 0.0.0.0/0 via an internet gateway). "
                "The server may be created but unreachable by SSH. Add an internet gateway route, or set subnet_id."
            )
        return subnet

    def _reaches_internet(self, subnet):
        """Best effort: True unless we can clearly see the subnet has no internet-gateway route."""
        try:
            table = self.network.get_route_table(subnet.route_table_id).data
            for rule in table.route_rules:
                target = (rule.network_entity_id or "").lower()
                if rule.destination in ("0.0.0.0/0", "::/0") and "internetgateway" in target:
                    return True
            return False
        except Exception:  # cannot tell (permissions, odd setup): do not cry wolf
            return True

    def _pick_ads(self, all_ads):
        wanted = [a.strip() for a in self.s.availability_domains.split(",") if a.strip()]
        ads = all_ads if wanted == ["auto"] or not wanted else wanted
        if self.subnet.availability_domain:  # an AD-specific subnet pins the AD
            ads = [self.subnet.availability_domain]
        offering = []
        for ad in ads:
            try:
                shapes = self.compute.list_shapes(self.compartment, availability_domain=ad).data
                if any(sh.shape == SHAPE for sh in shapes):
                    offering.append(ad)
            except oci.exceptions.ServiceError:
                offering.append(ad)  # cannot tell, so do not exclude it
        return offering or ads

    def _pick_image(self):
        s = self.s
        if s.image_id != "auto":
            return self.compute.get_image(s.image_id).data
        for version in (s.os_version, None):  # fall back to the newest version of the OS
            query = dict(operating_system=s.os, shape=SHAPE, sort_by="TIMECREATED", sort_order="DESC")
            if version:
                query["operating_system_version"] = version
            images = self.compute.list_images(self.compartment, **query).data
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


def ask(question, default=None, check=None):
    if not sys.stdin.isatty():
        raise Fatal("'setup' asks questions, so run it in a terminal.")
    while True:
        answer = input(f"{question}" + (f" [{default}]" if default not in (None, "") else "") + ": ").strip()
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


def make_api_key(directory):
    """Create an Oracle API key pair; return (private_path, public_pem, fingerprint)."""
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_path = directory / "oci_api_key.pem"
    private_path.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL, ser.NoEncryption()))
    os.chmod(private_path, 0o600)
    public = key.public_key()
    der = public.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
    digest = hashlib.md5(der).hexdigest()
    fingerprint = ":".join(digest[i : i + 2] for i in range(0, 32, 2))
    pem = public.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode()
    return private_path, pem, fingerprint


def make_ssh_key(directory):
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ed25519

    key = ed25519.Ed25519PrivateKey.generate()
    private_path = directory / "a1_ssh_key"
    private_path.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()))
    os.chmod(private_path, 0o600)
    public = key.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode()
    (directory / "a1_ssh_key.pub").write_text(public + "\n")
    return private_path, public


def setup_credentials():
    """Return the oci_config_file setting to use (creating the credentials if needed)."""
    default_config = Path.home() / ".oci" / "config"
    mine = LOCAL / "oci_config"
    for path, label in ((mine, "your saved Oracle credentials"), (default_config, "the Oracle CLI credentials in ~/.oci/config")):
        if path.is_file() and ask_yes(f"Found {label}. Use them?", default=True):
            return ".local/oci_config" if path == mine else str(path)

    print(
        "\nStep 1 of 3: connect to your Oracle account\n"
        "  Open https://cloud.oracle.com and sign in. Then:\n"
        "  - Click your profile icon (top right) > 'User settings' > copy the OCID (starts with ocid1.user).\n"
        "  - Click your profile icon > 'Tenancy: ...' > copy the OCID (starts with ocid1.tenancy) and note the\n"
        "    'Home region' identifier shown on that page (for example ap-mumbai-1).\n"
    )
    user = ask("User OCID", check=must_start_with("ocid1.user.", "a user OCID"))
    tenancy = ask("Tenancy OCID", check=must_start_with("ocid1.tenancy.", "a tenancy OCID"))
    region = ask(
        "Home region identifier (e.g. ap-mumbai-1)",
        check=lambda v: None if re.fullmatch(r"[a-z]+-[a-z0-9]+-\d+", v) else "Use the identifier form, like us-ashburn-1.",
    )
    LOCAL.mkdir(parents=True, exist_ok=True)
    private_path, public_pem, fingerprint = make_api_key(LOCAL)
    config_path = LOCAL / "oci_config"
    config_text = f"[DEFAULT]\nuser={user}\nfingerprint={fingerprint}\ntenancy={tenancy}\nregion={region}\nkey_file={private_path.name}\n"
    config_path.write_text(config_text)
    os.chmod(config_path, 0o600)

    print(
        "\nI created a new API key for this tool. Now give it to Oracle:\n"
        "  Profile icon > 'User settings' > 'Tokens and keys' (or 'API keys') > 'Add API key' >\n"
        "  'Paste a public key' > paste everything between the lines below > 'Add'.\n"
        "  (If a configuration-file preview appears, ignore it; the tool already has it.)\n"
    )
    print(public_pem)
    while True:
        ask("Press Enter once you have added the key")
        settings = Settings(oci_config_file=".local/oci_config")
        try:
            cloud = Cloud.connect(settings)
            cloud.identity.get_user(user)
            subs = cloud.identity.list_region_subscriptions(tenancy).data
            home = next((r.region_name for r in subs if r.is_home_region), region)
            if home != region:
                print(f"  Note: your home region is {home}, not {region}. Fixed.")
                config_path.write_text(config_text.replace(f"region={region}", f"region={home}"))
            print("  [ok] Oracle accepted the key.")
            return ".local/oci_config"
        except oci.exceptions.ServiceError as e:
            print(f"  ! Oracle said {e.status} {e.code}. Usually the key was not added yet, or was pasted incompletely.")
        except NETWORK_ERRORS as e:
            print(f"  ! Cannot reach Oracle: {e}")


def cmd_setup(args):
    LOCAL.mkdir(parents=True, exist_ok=True)
    print("A1 Hunter setup: about 3 minutes. Press Ctrl+C to quit at any time.\n")
    if SETTINGS_FILE.is_file() and not ask_yes("Settings already exist. Redo them?", default=False):
        print("Keeping your settings. Run 'python3 hunter.py check' to verify them.")
        return EXIT_OK

    config_setting = setup_credentials()
    base = Settings(oci_config_file=config_setting)
    cloud = Cloud.connect(base)
    used_ocpus, used_mem, used_gb, _ = with_network_retries(cloud.usage)
    left_ocpus, left_mem, left_gb = FREE_OCPUS - used_ocpus, FREE_MEMORY_GB - used_mem, FREE_STORAGE_GB - used_gb
    if left_ocpus < 1 or left_mem < 1:
        raise Fatal("Your free Arm allowance is already fully used by existing servers. Nothing to create.")

    print(
        f"\nStep 2 of 3: the server\n  Free allowance left: {left_ocpus} OCPU, {left_mem} GB RAM, {left_gb} GB disk.\n"
        "  Just press Enter to take everything that is left (recommended)."
    )
    name = ask("Server name", "a1-free")
    ocpus = int(ask("OCPUs", str(left_ocpus), lambda v: None if v.isdigit() and 1 <= int(v) <= left_ocpus else f"Pick 1 to {left_ocpus}."))
    memory = int(ask("RAM in GB", str(min(left_mem, ocpus * 6)), lambda v: None if v.isdigit() and ocpus <= int(v) <= left_mem else f"Pick {ocpus} to {left_mem}."))
    boot_default = min(left_gb, 100)
    boot = int(ask("Disk in GB", str(boot_default), lambda v: None if v.isdigit() and MIN_BOOT_GB <= int(v) <= left_gb else f"Pick {MIN_BOOT_GB} to {left_gb}."))

    print(
        "\nStep 3 of 3: how you will log in\n"
        "  Paste your SSH PUBLIC key (one line starting with ssh-, from the id_*.pub file on your own computer),\n"
        "  or just press Enter and I will create a key pair for you."
    )
    ssh = ask("SSH public key", "", lambda v: None if not v or v.startswith(("ssh-", "ecdsa-")) else "That is not a public key line. It must start with ssh-.")
    if not ssh:
        private_path, ssh = make_ssh_key(LOCAL)
        print(f"  Created {private_path}. Copy that file to your computer (it is how you log in) and keep it safe.")

    telegram_token = telegram_chat = ""
    if ask_yes("\nWant Telegram notifications when the server is ready?", default=False):
        print("  Create a bot with @BotFather to get a token, then message your bot once, and get your chat id from @userinfobot.")
        telegram_token = ask("Bot token")
        telegram_chat = ask("Your chat id")

    SETTINGS_FILE.write_text(
        "[settings]\n"
        f"display_name = {name}\n"
        f"ocpus = {ocpus}\n"
        f"memory_in_gbs = {memory}\n"
        f"boot_volume_gb = {boot}\n"
        "os = Canonical Ubuntu\n"
        "os_version = 24.04\n"
        f"ssh_public_key = {ssh}\n"
        f"oci_config_file = {config_setting}\n"
        "retry_seconds = 30\n"
        "# Normally left alone: 'auto' picks the right value for your account.\n"
        "compartment_id = auto\n"
        "availability_domains = auto\n"
        "image_id = auto\n"
        "subnet_id = auto\n"
        f"telegram_bot_token = {telegram_token}\n"
        f"telegram_chat_id = {telegram_chat}\n"
    )
    os.chmod(SETTINGS_FILE, 0o600)
    print("\nSettings saved. Checking that everything works...\n")
    return cmd_check(args)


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
