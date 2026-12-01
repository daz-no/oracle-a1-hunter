import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import oci  # noqa: E402

import hunter  # noqa: E402

PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDtqJ7zOtqQtYqOo0CpvDXNlMhV3HeJDpjrASKGLWdop test"


def svc_error(status, code, message):
    return oci.exceptions.ServiceError(status, code, {}, message)


def make_cloud(**overrides):
    settings = hunter.Settings(ssh_public_key=PUB).validate()
    cloud = hunter.Cloud(settings, "tenancy", "user", "ap-mumbai-1", mock.Mock(), mock.Mock(), mock.Mock(), mock.Mock())
    serializer = oci.base_client.BaseClient.__new__(oci.base_client.BaseClient)
    serializer.complex_type_mappings = vars(oci.core.models)
    cloud.compute.base_client = serializer
    cloud.ads, cloud.image, cloud.subnet = ["AD-1"], NS(id="img", display_name="Ubuntu"), NS(id="sn", display_name="public")
    for key, value in overrides.items():
        setattr(cloud, key, value)
    return cloud


class Quiet(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(hunter, "sleep", lambda s: None)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.notes = mock.Mock()


class ClassifyTests(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(hunter.classify(svc_error(500, "InternalError", "Out of host capacity.")), "capacity")
        self.assertEqual(hunter.classify(svc_error(429, "TooManyRequests", "slow down")), "rate")
        self.assertEqual(hunter.classify(svc_error(400, "LimitExceeded", "limit")), "fatal")
        self.assertEqual(hunter.classify(svc_error(401, "NotAuthenticated", "no")), "fatal")
        self.assertEqual(hunter.classify(svc_error(404, "NotAuthorizedOrNotFound", "no")), "fatal")
        self.assertEqual(hunter.classify(svc_error(503, "ServiceUnavailable", "later")), "transient")
        self.assertEqual(hunter.classify(svc_error(409, "Conflict", "later")), "transient")


class SettingsTests(unittest.TestCase):
    def test_defaults_are_valid(self):
        hunter.Settings(ssh_public_key=PUB).validate()

    def test_rejects_old_4_ocpu_limit(self):
        with self.assertRaises(hunter.Fatal) as ctx:
            hunter.Settings(ocpus=4, memory_in_gbs=24, ssh_public_key=PUB).validate()
        self.assertIn("ocpus", str(ctx.exception))

    def test_rejects_private_key(self):
        with self.assertRaises(hunter.Fatal):
            hunter.Settings(ssh_public_key="-----BEGIN OPENSSH PRIVATE KEY-----").validate()

    def test_reads_key_from_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "id.pub"
            path.write_text(PUB + "\n")
            self.assertEqual(hunter.Settings(ssh_public_key=str(path)).validate().ssh_key_text, PUB)

    def test_load_from_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "settings.ini"
            path.write_text(f"[settings]\n# a full-line comment\nocpus = 1\nmemory_in_gbs = 6\nssh_public_key = {PUB}\n")
            s = hunter.load_settings(path)
            self.assertEqual((s.ocpus, s.memory_in_gbs), (1, 6))

    def test_non_number(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "settings.ini"
            path.write_text(f"[settings]\nocpus = two\nssh_public_key = {PUB}\n")
            with self.assertRaises(hunter.Fatal):
                hunter.load_settings(path)

    def test_load_preserves_hash_in_key_comment(self):
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDtqJ7zOtqQtYqOo0CpvDXNlMhV3HeJDpjrASKGLWdop user@host#1"
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "settings.ini"
            path.write_text(f"[settings]\n# a full-line comment is still ignored\nssh_public_key = {key}\n")
            self.assertEqual(hunter.load_settings(path).ssh_key_text, key)

    def test_bad_ini_does_not_echo_configuration_contents(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "settings.ini"
            path.write_text("[settings]\nsecret-with-no-equals\n")
            with self.assertRaisesRegex(hunter.Fatal, "INI syntax") as caught:
                hunter.load_settings(path)
            self.assertNotIn("secret-with-no-equals", str(caught.exception))

    def test_explicit_boot_volume_requires_at_least_50_gb(self):
        with self.assertRaisesRegex(hunter.Fatal, "between 50 and 200"):
            hunter.Settings(ssh_public_key=PUB, boot_volume_gb=49).validate()


class HuntTests(Quiet):
    def setUp(self):
        super().setUp()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.cloud = make_cloud(ads=["AD-1", "AD-2"])
        self.cloud.find_instance = mock.Mock(return_value=None)
        self.journal = hunter.LaunchJournal(self.cloud, Path(temporary.name) / "launch-state.json")
        self.instance = NS(id="instance", shape=hunter.SHAPE, lifecycle_state="PROVISIONING", display_name="a1-free")
        self.launch = self.cloud.compute.launch_instance

    def test_rotates_domains_and_tokens_after_explicit_capacity_rejection(self):
        self.launch.side_effect = [
            svc_error(500, "InternalError", "Out of host capacity."),
            svc_error(500, "InternalError", "Out of host capacity."),
            NS(data=self.instance),
        ]
        record = hunter.hunt(self.cloud, self.notes, self.journal)
        self.assertEqual(record["instance_id"], self.instance.id)
        requests = [call.args[0]["availabilityDomain"] for call in self.launch.call_args_list]
        tokens = {call.kwargs["opc_retry_token"] for call in self.launch.call_args_list}
        self.assertEqual(requests, ["AD-1", "AD-2", "AD-1"])
        self.assertEqual(len(tokens), 3)

    def test_rate_limit_backs_off_with_the_same_request(self):
        self.launch.side_effect = [svc_error(429, "TooManyRequests", "slow"), NS(data=self.instance)]
        waits = []
        with mock.patch.object(hunter, "sleep", waits.append):
            hunter.hunt(self.cloud, self.notes, self.journal)
        self.assertGreaterEqual(waits[0], 60)
        first, second = self.launch.call_args_list
        self.assertEqual(first.args, second.args)
        self.assertEqual(first.kwargs["opc_retry_token"], second.kwargs["opc_retry_token"])

    def test_definitive_limit_error_clears_rejected_request(self):
        self.launch.side_effect = svc_error(400, "LimitExceeded", "limit")
        with self.assertRaises(hunter.Fatal):
            hunter.hunt(self.cloud, self.notes, self.journal)
        self.assertEqual(self.launch.call_count, 1)
        self.assertIsNone(self.journal.read())

    def test_timeout_then_empty_lookup_replays_the_exact_request(self):
        self.launch.side_effect = [oci.exceptions.RequestException("timeout"), NS(data=self.instance)]
        hunter.hunt(self.cloud, self.notes, self.journal)
        self.assertEqual(self.launch.call_count, 2)
        first, second = self.launch.call_args_list
        self.assertEqual(first.args, second.args)
        self.assertEqual(first.kwargs["opc_retry_token"], second.kwargs["opc_retry_token"])

    def test_reconciles_instance_tag_after_a_timeout(self):
        pending = self.journal.begin("AD-1")
        self.instance.freeform_tags = {hunter.REQUEST_TAG: pending["token"]}
        self.cloud.find_instance.side_effect = [None, self.instance]
        self.launch.side_effect = oci.exceptions.RequestException("timeout")
        record = hunter.hunt(self.cloud, self.notes, self.journal, pending)
        self.assertEqual(record["instance_id"], self.instance.id)
        self.assertEqual(self.launch.call_count, 1)

    def test_restart_replays_persisted_payload_without_reselecting_image_or_domain(self):
        self.launch.side_effect = [KeyboardInterrupt, NS(data=self.instance)]
        with self.assertRaises(KeyboardInterrupt):
            hunter.hunt(self.cloud, self.notes, self.journal)
        pending = self.journal.read()
        self.cloud.ads = []
        self.cloud.image = NS(id="new-image")
        with mock.patch.object(self.cloud, "prepare") as preflight:
            hunter.hunt(self.cloud, self.notes, self.journal, pending)
        first, second = self.launch.call_args_list
        self.assertEqual(first.args, second.args)
        self.assertEqual(first.kwargs["opc_retry_token"], second.kwargs["opc_retry_token"])
        preflight.assert_not_called()
        self.assertEqual(self.journal.read()["instance_id"], self.instance.id)

    def test_expired_token_stops_without_another_post(self):
        pending = self.journal.begin("AD-1")
        with mock.patch.object(hunter.time, "time", return_value=pending["created"] + hunter.RETRY_TOKEN_MAX_AGE):
            with self.assertRaisesRegex(hunter.Fatal, "too old"):
                hunter.hunt(self.cloud, self.notes, self.journal, pending)
        self.launch.assert_not_called()
        self.assertEqual(self.journal.read(), pending)

    def test_invalidated_token_preserves_state_and_stops(self):
        pending = self.journal.begin("AD-1")
        self.launch.side_effect = svc_error(409, "InvalidatedRetryToken", "expired")
        with self.assertRaisesRegex(hunter.Fatal, "invalidated"):
            hunter.hunt(self.cloud, self.notes, self.journal, pending)
        self.assertEqual(self.journal.read(), pending)
        self.assertEqual(self.launch.call_count, 1)

    def test_changed_settings_require_resolution_before_replay(self):
        pending = self.journal.begin("AD-1")
        self.cloud.s.os_version = "22.04"
        with self.assertRaisesRegex(hunter.Fatal, "settings changed"):
            hunter.hunt(self.cloud, self.notes, self.journal, pending)
        self.launch.assert_not_called()

    def test_untagged_name_collision_cannot_be_adopted_as_the_pending_launch(self):
        pending = self.journal.begin("AD-1")
        self.instance.freeform_tags = {}
        self.cloud.find_instance.return_value = self.instance
        with self.assertRaisesRegex(hunter.Fatal, "does not match"):
            hunter.hunt(self.cloud, self.notes, self.journal, pending)
        self.launch.assert_not_called()

    def test_launch_uses_oci_wire_format_and_disables_sdk_retries(self):
        pending = self.journal.begin("AD-1")
        self.launch.return_value = NS(data=self.instance)
        self.cloud.launch(pending["request"], pending["token"])
        self.assertIsInstance(self.launch.call_args.kwargs["retry_strategy"], oci.retry.NoneRetryStrategy)
        self.assertEqual(self.launch.call_args.kwargs["opc_retry_token"], pending["token"])
        details = self.launch.call_args.args[0]
        self.assertTrue(details["createVnicDetails"]["assignPublicIp"])
        self.assertEqual(details["shapeConfig"], {"ocpus": 2, "memoryInGBs": 12})
        self.assertEqual(details["freeformTags"], {hunter.REQUEST_TAG: pending["token"]})


class ProvisioningTests(Quiet):
    def test_waits_for_running_and_an_ip_then_reports_ssh_once(self):
        cloud = make_cloud()
        launching = NS(id="instance", lifecycle_state="PROVISIONING", display_name="a1-free", image_id="ubuntu")
        ready = NS(**vars(launching))
        ready.lifecycle_state = "RUNNING"
        cloud.compute.get_instance.side_effect = [NS(data=launching), NS(data=ready), NS(data=ready), NS(data=ready)]
        cloud.compute.get_image.return_value = NS(data=NS(operating_system="Canonical Ubuntu"))
        cloud.public_ip = mock.Mock(side_effect=[None, "203.0.113.7", "203.0.113.7"])
        with tempfile.TemporaryDirectory() as folder:
            result = Path(folder) / "RESULT.txt"
            with mock.patch.object(hunter, "RESULT_FILE", result):
                hunter.finish(cloud, self.notes, launching.id, {})
                hunter.finish(cloud, self.notes, launching.id, {})
            self.assertIn("ssh ubuntu@203.0.113.7", result.read_text())
        self.assertEqual(cloud.compute.get_instance.call_count, 4)
        self.notes.send.assert_called_once()

    def test_stopped_instance_requires_attention_instead_of_reprovisioning(self):
        cloud = make_cloud()
        cloud.compute.get_instance.return_value = NS(data=NS(lifecycle_state="STOPPED"))
        with self.assertRaisesRegex(hunter.Fatal, "STOPPED"):
            hunter.finish(cloud, self.notes, "instance", {})
        cloud.compute.launch_instance.assert_not_called()

    def test_local_lock_releases_and_rejects_concurrent_holder(self):
        with tempfile.TemporaryDirectory() as folder:
            local = Path(folder)
            with mock.patch.object(hunter, "LOCAL", local), mock.patch.object(hunter, "LOCK_FILE", local / "lock"):
                with hunter.acquire_lock():
                    with self.assertRaisesRegex(hunter.Fatal, "Cannot lock"):
                        hunter.acquire_lock()
                with hunter.acquire_lock():
                    pass


class PrepareTests(Quiet):
    def _cloud(self, instances=(), volumes=(), boot_volumes=(), child_volumes=()):
        cloud = make_cloud()
        cloud.identity.list_region_subscriptions.return_value = NS(data=[NS(region_name="ap-mumbai-1", is_home_region=True)])
        cloud.identity.list_availability_domains.return_value = NS(data=[NS(name="AD-1")])
        subnet = NS(lifecycle_state="AVAILABLE", prohibit_public_ip_on_vnic=False, availability_domain=None,
                    id="sn", display_name="public", route_table_id="rt", cidr_block="10.0.0.0/24", security_list_ids=["sl"])
        cloud.network.get_route_table.return_value = NS(data=NS(route_rules=[
            NS(destination="0.0.0.0/0", network_entity_id="ocid1.internetgateway.oc1..a"),
        ]))
        cloud.network.get_internet_gateway.return_value = NS(data=NS(is_enabled=True, lifecycle_state="AVAILABLE"))
        cloud.network.get_security_list.return_value = NS(data=NS(ingress_security_rules=[
            NS(source="203.0.113.0/24", source_type="CIDR_BLOCK", protocol="6",
               tcp_options=NS(destination_port_range=NS(min=22, max=22))),
        ]))
        image = NS(id="img", display_name="Ubuntu 24.04 aarch64", size_in_mbs=47694, lifecycle_state="AVAILABLE",
                   compartment_id=None, listing_type="NONE", operating_system="Canonical Ubuntu")
        lists = {
            cloud.identity.list_compartments: [NS(id="child")] if child_volumes else [],
            cloud.compute.list_instances: list(instances),
            cloud.blockstorage.list_volumes: list(volumes),
            cloud.blockstorage.list_boot_volumes: list(boot_volumes),
            cloud.network.list_subnets: [subnet],
            cloud.compute.list_shapes: [NS(shape=hunter.SHAPE)],
            cloud.compute.list_images: [image],
            cloud.compute.list_image_shape_compatibility_entries: [],
        }
        cloud.compute.get_image.return_value = NS(data=image)
        cloud.network.get_subnet.return_value = NS(data=subnet)

        def fake_all(call, **kw):
            if kw.get("compartment_id") == "child":
                return NS(data=list(child_volumes) if call == cloud.blockstorage.list_boot_volumes else [])
            data = lists[call]
            if call == cloud.compute.list_instances and "display_name" in kw:
                data = [i for i in data if i.display_name == kw["display_name"]]
            return NS(data=data)

        patcher = mock.patch("oci.pagination.list_call_get_all_results", side_effect=fake_all)
        patcher.start()
        self.addCleanup(patcher.stop)
        return cloud

    def test_ok_on_clean_account(self):
        cloud = self._cloud()
        self.assertIsNone(cloud.prepare())
        self.assertEqual(cloud.ads, ["AD-1"])

    def test_micro_boot_volume_counts_against_storage(self):
        micro = NS(size_in_gbs=50, lifecycle_state="AVAILABLE")
        cloud = self._cloud(boot_volumes=[micro, NS(size_in_gbs=50, lifecycle_state="AVAILABLE")])
        cloud.s.boot_volume_gb = 120  # only 100 free
        with self.assertRaises(hunter.Fatal) as ctx:
            cloud.prepare()
        self.assertIn("100", str(ctx.exception))

    def test_arm_allowance_exhausted(self):
        a1 = NS(shape=hunter.SHAPE, lifecycle_state="RUNNING", display_name="other", shape_config=NS(ocpus=2.0, memory_in_gbs=12.0))
        with self.assertRaises(hunter.Fatal):
            self._cloud(instances=[a1]).prepare()

    def test_existing_instance_means_done(self):
        mine = NS(shape=hunter.SHAPE, lifecycle_state="RUNNING", display_name="a1-free", shape_config=NS(ocpus=2.0, memory_in_gbs=12.0))
        self.assertIs(self._cloud(instances=[mine]).prepare(), mine)

    def test_wrong_region(self):
        cloud = self._cloud()
        cloud.region = "us-ashburn-1"
        with self.assertRaises(hunter.Fatal) as ctx:
            cloud.prepare()
        self.assertIn("HOME region", str(ctx.exception))

    def test_name_taken_by_other_shape(self):
        micro = NS(shape="VM.Standard.E2.1.Micro", lifecycle_state="RUNNING", display_name="a1-free", shape_config=None)
        with self.assertRaises(hunter.Fatal):
            self._cloud(instances=[micro]).prepare()

    def test_rejects_subnet_without_internet_route(self):
        cloud = self._cloud()
        cloud.network.get_route_table.return_value = NS(data=NS(route_rules=[]))
        with self.assertRaisesRegex(hunter.Fatal, "No usable public subnet"):
            cloud.prepare()

    def test_rejects_subnet_without_ssh_ingress(self):
        cloud = self._cloud()
        cloud.network.get_security_list.return_value = NS(data=NS(ingress_security_rules=[]))
        with self.assertRaisesRegex(hunter.Fatal, "TCP 22"):
            cloud.prepare()

    def test_counts_disk_in_a_child_compartment(self):
        cloud = self._cloud(child_volumes=[NS(size_in_gbs=160, lifecycle_state="AVAILABLE")])
        with self.assertRaisesRegex(hunter.Fatal, "only 40 GB.*at least 50 GB"):
            cloud.prepare()

    def test_rejects_unknown_availability_domain(self):
        cloud = self._cloud()
        cloud.s.availability_domains = "AD-2"
        with self.assertRaisesRegex(hunter.Fatal, "Unknown availability domain"):
            cloud.prepare()

    def test_rejects_ad_specific_subnet_outside_configured_domain(self):
        cloud = self._cloud()
        cloud.s.subnet_id = "sn"
        cloud.network.get_subnet.return_value.data.availability_domain = "AD-2"
        with self.assertRaisesRegex(hunter.Fatal, "selected availability domains"):
            cloud.prepare()

    def test_rejects_explicit_image_without_a1_compatibility(self):
        cloud = self._cloud()
        cloud.s.image_id = "img"
        with self.assertRaisesRegex(hunter.Fatal, "incompatible"):
            cloud.prepare()

    def test_respects_image_disk_minimum(self):
        cloud = self._cloud()
        cloud.compute.get_image.return_value.data.size_in_mbs = 100 * 1024 + 1
        with self.assertRaisesRegex(hunter.Fatal, "at least 101 GB"):
            cloud.prepare()

    def test_stops_when_tenancy_usage_cannot_be_read(self):
        cloud = self._cloud()
        with mock.patch.object(cloud, "_all", side_effect=svc_error(404, "NotAuthorizedOrNotFound", "denied")):
            with self.assertRaisesRegex(hunter.Fatal, "Cannot verify tenancy-wide usage"):
                cloud.usage()

    def test_prefers_subnet_that_reaches_internet(self):
        cloud = self._cloud()
        with_igw = cloud.network.get_subnet.return_value.data
        no_igw = NS(**vars(with_igw))
        no_igw.route_table_id = "rt-bad"
        good_table = cloud.network.get_route_table.return_value

        def route_table(table_id):
            return good_table if table_id == "rt" else NS(data=NS(route_rules=[]))

        cloud.network.get_route_table.side_effect = route_table
        with mock.patch("oci.pagination.list_call_get_all_results", return_value=NS(data=[no_igw, with_igw])):
            self.assertIs(cloud._pick_subnet(["AD-1"]), with_igw)


class CredentialTests(unittest.TestCase):
    def test_failed_setup_keeps_existing_settings(self):
        with tempfile.TemporaryDirectory() as d:
            directory = Path(d)
            path = directory / "settings.ini"
            original = hunter.ini_bytes("settings", {"ssh_public_key": PUB})
            path.write_bytes(original)
            cloud = mock.Mock()
            cloud.prepare.side_effect = hunter.Fatal("Access denied")
            with (
                mock.patch.object(hunter, "SETTINGS_FILE", path),
                mock.patch.object(hunter, "LOCAL", directory),
                mock.patch.object(hunter, "LOCK_FILE", directory / "lock"),
                mock.patch.object(hunter.sys.stdin, "isatty", return_value=True),
                mock.patch.object(hunter, "setup_credentials", return_value=directory / "oci_config.pending"),
                mock.patch.object(hunter, "ask", return_value="a1-free"),
                mock.patch.object(hunter, "ask_yes", side_effect=[True, True, False]),
                mock.patch.object(hunter.Cloud, "connect", return_value=cloud),
                mock.patch("builtins.print"),
            ):
                with self.assertRaisesRegex(hunter.Fatal, "Access denied"):
                    hunter.cmd_setup(None)
            self.assertEqual(path.read_bytes(), original)

    def test_generated_ssh_key_is_reused_after_interruption(self):
        with tempfile.TemporaryDirectory() as d:
            path, original = hunter.make_ssh_key(Path(d))
            path.with_suffix(".pub").unlink()
            self.assertEqual(hunter.make_ssh_key(Path(d)), (path, original))
            self.assertEqual(path.with_suffix(".pub").read_text().strip(), original)

    def test_notification_error_cannot_log_bot_token(self):
        settings = hunter.Settings(telegram_bot_token="secret", telegram_chat_id="1")
        with mock.patch("urllib.request.urlopen", side_effect=ValueError("URL includes secret")):
            with self.assertLogs("hunter", level="WARNING") as logs:
                hunter.Notifier(settings).send("hello")
        self.assertNotIn("secret", str(logs.output))

    def test_relative_key_file_resolves_next_to_config(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            _, _, fingerprint = hunter.make_api_key(d)
            (d / "oci_config").write_text(
                f"[DEFAULT]\nuser=ocid1.user.oc1..a\nfingerprint={fingerprint}\n"
                "tenancy=ocid1.tenancy.oc1..a\nregion=ap-mumbai-1\nkey_file=oci_api_key.pem\n"
            )
            config = hunter.load_oci_config(hunter.Settings(oci_config_file=str(d / "oci_config")))
            self.assertEqual(Path(config["key_file"]), d / "oci_api_key.pem")

    def test_missing_credentials_is_friendly(self):
        with self.assertRaises(hunter.Fatal) as ctx:
            hunter.load_oci_config(hunter.Settings(oci_config_file="/nonexistent/config"))
        self.assertIn("setup", str(ctx.exception))


class NetworkRetryTests(Quiet):
    def test_waits_out_network_blip(self):
        calls = [oci.exceptions.RequestException("down"), "ok"]

        def fn():
            value = calls.pop(0)
            if isinstance(value, Exception):
                raise value
            return value

        self.assertEqual(hunter.with_network_retries(fn), "ok")

    def test_fatal_service_error_stops(self):
        def fn():
            raise svc_error(401, "NotAuthenticated", "bad key")

        with self.assertRaises(hunter.Fatal):
            hunter.with_network_retries(fn)


if __name__ == "__main__":
    unittest.main()
