"""Run with: python3 -m unittest discover exporters/proxmox-checks"""
import unittest

from proxmox_checks import Collector, newest, parse_disks, parse_log

HEAD = "INFO: starting new backup job: vzdump --all 1 --storage pve-backups --mode snapshot"


def good(vmid, at, took="00:02:00", size="1.50GB"):
    return [f"INFO: Starting Backup of VM {vmid} (lxc)", f"INFO: Backup started at {at}",
            f"INFO: archive file size: {size}", f"INFO: Finished Backup of VM {vmid} ({took})"]


class ParseLog(unittest.TestCase):
    def test_good_run(self):
        storage, r = parse_log([HEAD, *good(201, "2026-12-13 00:00:08", "00:18:16"), *good(202, "2026-12-13 00:18:24")], 1000)
        self.assertEqual(storage, "pve-backups")
        self.assertEqual([(x["id"], x["start"], x["ok"]) for x in r], [(201, 1000, True), (202, 2096, True)])
        self.assertEqual((r[0]["seconds"], r[0]["bytes"]), (1096, 1.5 * 2**30))

    def test_one_guest_fails_in_the_middle(self):
        bad = ["INFO: Starting Backup of VM 204 (lxc)", "ERROR: Backup of VM 204 failed - Configuration file does not exist"]
        _, r = parse_log([HEAD, *good(202, "2026-11-29 01:00:00"), *bad, *good(207, "2026-11-29 01:21:33")], 0)
        self.assertEqual({x["id"]: x["ok"] for x in r}, {202: True, 204: False, 207: True})

    def test_interrupted_job_is_a_failure(self):
        _, r = parse_log([HEAD, "INFO: Starting Backup of VM 200 (lxc)", "INFO: Backup started at 2026-11-22 01:00:00", "INFO: starting first sync"], 5)
        self.assertEqual((r[0]["ok"], r[0]["start"]), (False, 5))


class ParseDisks(unittest.TestCase):
    def test_shared_local_and_bind_mounts(self):
        config = {"hostname": "x", "rootfs": "pve-guests:301/vm-301-disk-0.raw,size=8G", "mp0": "/mnt/nas/media,mp=/media", "mp2": "/var/lib/tdarr-cache,mp=/opt/tdarr/cache,shared=1",
                  "mp1": "local-lvm:vm-301-disk-1,mp=/cache,size=50G", "unused0": "local-lvm:vm-301-disk-2"}
        self.assertEqual(parse_disks(config, {"pve-guests"}, ("/mnt/nas/",)), [("mp0", "/mnt/nas/media", 0), ("mp1", "local-lvm", 1), ("mp2", "/var/lib/tdarr-cache", 1), ("rootfs", "pve-guests", 0), ("unused0", "local-lvm", 1)])


class AcrossNodes(unittest.TestCase):
    def run_(self, vmid, start, ok):
        return {"id": vmid, "start": start, "ok": ok, "seconds": 1, "bytes": 1}

    def test_guest_that_moved_uses_the_newest_run(self):
        last, good_ = newest([self.run_(201, 300, True), self.run_(201, 100, False), self.run_(201, 200, True)])
        self.assertEqual((last[201]["start"], good_[201]["start"]), (300, 300))

    def test_a_failure_keeps_the_older_good_date(self):
        last, good_ = newest([self.run_(204, 100, True), self.run_(204, 200, False)])
        self.assertEqual((last[204]["ok"], good_[204]["start"]), (False, 100))

    def test_page(self):
        c = Collector.__new__(Collector)
        c.nodes, c.nodes_seen = ["node1"], {"node1"}
        c.storage, c.node_ok = "pve-backups", {"node1": 1}
        c.disks = {201: [("rootfs", "pve-guests", 0)]}
        c.jobs = {"a": ("pve-backups", [self.run_(201, 50, True), self.run_(999, 50, True)]), "b": ("pve-offsite", [self.run_(201, 90, True)])}
        page = c.render({201: "traefik", 306: "blog"}, 100)
        self.assertIn('backup_last_success_timestamp_seconds{id="201",name="traefik",storage="pve-backups"} 50', page)  # not the offsite run
        self.assertIn('backup_last_success_timestamp_seconds{id="306",name="blog",storage="pve-backups"} 0', page)  # never backed up
        self.assertNotIn('backup_last_run_success{id="306"', page)
        self.assertIn('guest_disk_local{id="201",name="traefik",disk="rootfs",storage="pve-guests"} 0', page)
        self.assertNotIn('id="999"', page)  # deleted guest
        c.nodes = ["node1", "node2"]  # node2's history was never read, so don't guess
        self.assertNotIn("backup_last_success", c.render({306: "blog"}, 100))


if __name__ == "__main__":
    unittest.main()
