import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pypdf import PdfReader, PdfWriter
import app as it_app


class ITToolsTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.orig_data_file = it_app.DATA_FILE
        it_app.DATA_FILE = Path(self.tmp_dir.name) / "switches.json"
        it_app.DATA_FILE.write_text(
            self.orig_data_file.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        it_app.app.testing = True
        self.client = it_app.app.test_client()

    def tearDown(self):
        it_app.DATA_FILE = self.orig_data_file
        self.tmp_dir.cleanup()

    def test_all_12_pages_render(self):
        routes = [
            "/",
            "/config-template",
            "/dns",
            "/mac",
            "/ssl",
            "/subnet",
            "/raid",
            "/chmod",
            "/cron",
            "/password",
            "/qr",
            "/pdf",
        ]
        for route in routes:
            resp = self.client.get(route)
            self.assertEqual(resp.status_code, 200, f"Route {route} failed")
            self.assertIn(b"IT Tools", resp.data)
            self.assertIn(b"/static/logo.png", resp.data)

    def test_static_logo(self):
        resp = self.client.get("/static/logo.png")
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(len(resp.data) > 100)

    def test_inventory_crud_and_yaml_import(self):
        # Add device
        resp = self.client.post(
            "/inventory/add",
            data={
                "name": "TEST-SW-01",
                "ip": "192.168.99.10",
                "username": "admin",
                "password": "secret",
                "device_type": "hp_comware",
                "group": "Core",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"TEST-SW-01", resp.data)

        switches = it_app.load_switches()
        added = next(s for s in switches if s["name"] == "TEST-SW-01")
        sid = added["id"]

        # Edit device (blank password keeps existing)
        resp = self.client.post(
            f"/inventory/edit/{sid}",
            data={
                "name": "TEST-SW-01-RENAMED",
                "ip": "192.168.99.11",
                "username": "netadmin",
                "password": "",
                "device_type": "arista_eos",
                "group": "Datacenter",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"TEST-SW-01-RENAMED", resp.data)
        updated = next(s for s in it_app.load_switches() if s["id"] == sid)
        self.assertEqual(updated["password"], "secret")
        self.assertEqual(updated["device_type"], "arista_eos")

        # Import YAML
        yaml_bytes = b"""
- name: YAML-SW-01
  host: 10.20.30.40
  username: readonly
  password: pw1
  device_type: cisco_ios
  group: Branch
"""
        resp = self.client.post(
            "/inventory/import",
            data={"file": (io.BytesIO(yaml_bytes), "switches.yaml")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"YAML-SW-01", resp.data)

        # Delete device
        resp = self.client.post(f"/inventory/delete/{sid}", follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        ids = [s["id"] for s in it_app.load_switches()]
        self.assertNotIn(sid, ids)

    def test_api_mac(self):
        resp = self.client.get("/api/mac?mac=00:1A:2B:3C:4D:5E")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("Ayecom", data["vendor"])

        bad = self.client.get("/api/mac?mac=0011")
        self.assertEqual(bad.status_code, 400)

    def test_api_dns(self):
        resp = self.client.get("/api/dns?domain=google.com")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        for key in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"):
            self.assertIn(key, data)
        self.assertTrue(len(data["A"]) > 0)

    def test_api_ssl(self):
        resp = self.client.get("/api/ssl?domain=google.com")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("issuer", data)
        self.assertIn("days_remaining", data)
        self.assertTrue(data["days_remaining"] > 0)

    def test_api_pdf_encrypt_and_compress(self):
        writer = PdfWriter()
        writer.add_blank_page(width=200, height=200)
        raw_buf = io.BytesIO()
        writer.write(raw_buf)
        pdf_bytes = raw_buf.getvalue()

        # Encrypt
        resp_enc = self.client.post(
            "/api/pdf/encrypt",
            data={
                "file": (io.BytesIO(pdf_bytes), "sample.pdf"),
                "password": "MySecretPassword123",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(resp_enc.status_code, 200)
        enc_reader = PdfReader(io.BytesIO(resp_enc.data))
        self.assertTrue(enc_reader.is_encrypted)
        self.assertNotEqual(enc_reader.decrypt("MySecretPassword123"), 0)

        # Compress
        resp_cmp = self.client.post(
            "/api/pdf/compress",
            data={"file": (io.BytesIO(pdf_bytes), "sample.pdf")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp_cmp.status_code, 200)
        cmp_reader = PdfReader(io.BytesIO(resp_cmp.data))
        self.assertEqual(len(cmp_reader.pages), 1)

    def test_stream_search_validation_and_empty_zone(self):
        resp_bad = self.client.get("/stream_search?mac=invalid")
        self.assertEqual(resp_bad.status_code, 200)
        self.assertIn(b"Invalid MAC address", resp_bad.data)

        resp_empty = self.client.get("/stream_search?mac=00:1A:2B:3C:4D:5E&group=NonExistentZone")
        self.assertEqual(resp_empty.status_code, 200)
        events = [
            json.loads(line[6:])
            for line in resp_empty.data.decode("utf-8").splitlines()
            if line.startswith("data: ")
        ]
        self.assertEqual(events[0]["type"], "init")
        self.assertEqual(events[0]["total"], 0)
        self.assertEqual(events[-1]["type"], "done")


if __name__ == "__main__":
    unittest.main(verbosity=2)
