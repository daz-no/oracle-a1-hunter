import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import oci  # noqa: E402

import hunter  # noqa: E402

PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample test"


def svc_error(status, code, message):
    return oci.exceptions.ServiceError(status, code, {}, message)


def make_cloud(**overrides):
    settings = hunter.Settings(ssh_public_key=PUB).validate()
    cloud = hunter.Cloud(settings, "tenancy", "user", "ap-mumbai-1", mock.Mock(), mock.Mock(), mock.Mock(), mock.Mock())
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
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample user@host#1"
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "settings.ini"
            path.write_text(f"[settings]\n# a full-line comment is still ignored\nssh_public_key = {key}\n")
            self.assertEqual(hunter.load_settings(path).ssh_key_text, key)


class HuntTests(Quiet):
    def test_retries_capacity_then_succeeds(self):
        cloud = make_cloud()
        cloud.compute.launch_instance.side_effect = [
            svc_error(500, "InternalError", "Out of host capacity."),
            svc_error(500, "InternalError", "Out of host capacity."),
            NS(data=NS(id="ocid", display_name="a1-free")),
        ]
        instance, attempts = hunter.hunt(cloud, self.notes)
        self.assertEqual((instance.id, attempts), ("ocid", 3))

    def test_rate_limit_backs_off(self):
        cloud = make_cloud()
        cloud.compute.launch_instance.side_effect = [
            svc_error(429, "TooManyRequests", "slow"),
            NS(data=NS(id="ocid", display_name="x")),
        ]
        waits = []
        with mock.patch.object(hunter, "sleep", waits.append):
            hunter.hunt(cloud, self.notes)
        self.assertGreaterEqual(waits[0], 60)  # doubled from 30

    def test_limit_exceeded_stops(self):
        cloud = make_cloud()
        cloud.compute.launch_instance.side_effect = svc_error(400, "LimitExceeded", "limit")
        with self.assertRaises(hunter.Fatal):
            hunter.hunt(cloud, self.notes)
        self.assertEqual(cloud.compute.launch_instance.call_count, 1)

    def test_timeout_does_not_double_create(self):
        """A timed-out launch may have succeeded; we must find it instead of launching again."""
        cloud = make_cloud()
        cloud.compute.launch_instance.side_effect = oci.exceptions.RequestException("timeout")
        created = NS(id="ocid", shape=hunter.SHAPE, lifecycle_state="PROVISIONING", display_name="a1-free")
        cloud.compute.list_instances.return_value = NS(data=[created], has_next_page=False, next_page=None)
        with mock.patch("oci.pagination.list_call_get_all_results", return_value=NS(data=[created])):
            instance, _ = hunter.hunt(cloud, self.notes)
        self.assertIs(instance, created)
        self.assertEqual(cloud.compute.launch_instance.call_count, 1)

    def test_never_uses_sdk_retries_for_launch(self):
        cloud = make_cloud()
        cloud.compute.launch_instance.return_value = NS(data=NS(id="x"))
        cloud.launch("AD-1")
        self.assertIsInstance(cloud.compute.launch_instance.call_args.kwargs["retry_strategy"], oci.retry.NoneRetryStrategy)
        details = cloud.compute.launch_instance.call_args.args[0]
        self.assertTrue(details.create_vnic_details.assign_public_ip)
        self.assertEqual(details.shape_config.ocpus, 2)


class PrepareTests(Quiet):
    def _cloud(self, instances=(), volumes=(), boot_volumes=()):
        cloud = make_cloud()
        cloud.identity.list_region_subscriptions.return_value = NS(data=[NS(region_name="ap-mumbai-1", is_home_region=True)])
        cloud.identity.list_availability_domains.return_value = NS(data=[NS(name="AD-1")])
        subnet = NS(lifecycle_state="AVAILABLE", prohibit_public_ip_on_vnic=False, availability_domain=None, id="sn", display_name="public", route_table_id="rt")
        cloud.network.get_route_table.return_value = NS(data=NS(route_rules=[NS(destination="0.0.0.0/0", network_entity_id="ocid1.internetgateway.oc1..a")]))
        cloud.compute.list_shapes.return_value = NS(data=[NS(shape=hunter.SHAPE)])
        cloud.compute.list_images.return_value = NS(data=[NS(id="img", display_name="Ubuntu 24.04 aarch64")])
        lists = {
            cloud.compute.list_instances: list(instances),
            cloud.blockstorage.list_volumes: list(volumes),
            cloud.blockstorage.list_boot_volumes: list(boot_volumes),
            cloud.network.list_subnets: [subnet],
        }

        def fake_all(call, **kw):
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

    def test_warns_but_proceeds_when_no_internet_route(self):
        cloud = self._cloud()
        cloud.network.get_route_table.return_value = NS(data=NS(route_rules=[NS(destination="10.0.0.0/16", network_entity_id="ocid1.localpeeringgateway.oc1..a")]))
        with self.assertLogs("hunter", level="WARNING") as logs:
            self.assertIsNone(cloud.prepare())
        self.assertTrue(any("no route to the internet" in m for m in logs.output))

    def test_prefers_subnet_that_reaches_internet(self):
        cloud = make_cloud()
        no_igw = NS(lifecycle_state="AVAILABLE", prohibit_public_ip_on_vnic=False, availability_domain=None, id="bad", display_name="no-igw", route_table_id="rt-bad")
        with_igw = NS(lifecycle_state="AVAILABLE", prohibit_public_ip_on_vnic=False, availability_domain=None, id="good", display_name="igw", route_table_id="rt-good")
        tables = {
            "rt-bad": NS(data=NS(route_rules=[])),
            "rt-good": NS(data=NS(route_rules=[NS(destination="0.0.0.0/0", network_entity_id="ocid1.internetgateway.oc1..a")])),
        }
        cloud.network.get_route_table.side_effect = lambda rt_id: tables[rt_id]
        with mock.patch("oci.pagination.list_call_get_all_results", return_value=NS(data=[no_igw, with_igw])):
            self.assertEqual(cloud._pick_subnet().id, "good")


class CredentialTests(unittest.TestCase):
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
