import importlib.machinery
import importlib.util
import json
import os
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
loader = importlib.machinery.SourceFileLoader("linas_dns_update", str(ROOT / "linas-dns-update"))
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)


class DnsUpdateTests(unittest.TestCase):
    def test_candidate_zones_order(self):
        self.assertEqual(list(mod.candidate_zones("nas.example.com")), [("nas.example.com", "@"), ("example.com", "nas")])
        self.assertEqual(list(mod.candidate_zones("_acme-challenge.nas.example.com"))[1:], [
            ("nas.example.com", "_acme-challenge"), ("example.com", "_acme-challenge.nas")])

    def test_duckdns_strips_suffix(self):
        self.assertEqual(mod.duck_subdomain({"domain": "mynas.duckdns.org"}), "mynas")
        self.assertEqual(mod.duck_subdomain({"domain": "mynas"}), "mynas")
        with self.assertRaises(mod.DnsError):
            mod.duck_subdomain({"domain": "a/b.duckdns.org"})

    def test_cloudflare_update_a_uses_zone_and_record_id(self):
        cfg = {"provider": "cloudflare", "username": "a" * 32, "secret": "token", "domain": "nas.example.com"}
        calls = []
        def fake_http(method, url, headers=None, body=None):
            calls.append((method, url, headers, body))
            if method == "GET":
                return 200, json.dumps({"success": True, "result": [{"id": "rec-1", "type": "A", "name": "nas.example.com"}]})
            return 200, json.dumps({"success": True, "result": {"id": "rec-1"}})
        with mock.patch.object(mod, "http_text", side_effect=fake_http):
            msg = mod.update_a({**cfg, "ip": "203.0.113.5"})
        self.assertIn("已更新", msg)
        self.assertEqual(calls[0][0], "GET")
        self.assertIn("/zones/" + "a" * 32 + "/dns_records?", calls[0][1])
        self.assertEqual(calls[1][0], "PATCH")
        self.assertIn("/dns_records/rec-1", calls[1][1])
        self.assertEqual(json.loads(calls[1][3].decode())["content"], "203.0.113.5")

    def test_cloudflare_success_false_is_error(self):
        cfg = {"provider": "cloudflare", "username": "a" * 32, "secret": "bad", "domain": "nas.example.com", "ip": "203.0.113.5"}
        with mock.patch.object(mod, "http_text", return_value=(403, json.dumps({"success": False, "errors": [{"message": "Invalid token"}]}))):
            with self.assertRaises(mod.DnsError) as ctx:
                mod.update_a(cfg)
        self.assertIn("Invalid token", str(ctx.exception))

    def test_alidns_update_queries_and_updates_signed_request(self):
        cfg = {"provider": "alidns", "username": "LTAI-test", "secret": "ali-secret", "domain": "nas.example.com", "ip": "203.0.113.6"}
        calls = []
        def fake_http(method, url, headers=None, body=None):
            calls.append(url)
            if "Action=DescribeDomainRecords" in url and "DomainName=nas.example.com" in url:
                return 400, json.dumps({"Code": "InvalidDomainName.NoExist", "Message": "no such domain"})
            if "Action=DescribeDomainRecords" in url:
                return 200, json.dumps({"TotalCount": 1, "DomainRecords": {"Record": [{"RecordId": "r-1", "RR": "nas", "Type": "A", "Value": "198.51.100.1"}]}})
            if "Action=UpdateDomainRecord" in url:
                return 200, json.dumps({"RecordId": "r-1"})
            raise AssertionError(url)
        with mock.patch.object(mod, "http_text", side_effect=fake_http):
            msg = mod.update_a(cfg)
        self.assertIn("已更新", msg)
        self.assertTrue(all("Signature=" in u for u in calls))
        self.assertIn("Action=UpdateDomainRecord", calls[-1])

    def test_dnspod_create_and_tc3_header(self):
        cfg = {"provider": "dnspod", "username": "AKIDtest", "secret": "tc-secret", "domain": "nas.example.com", "ip": "203.0.113.7"}
        actions = []
        def fake_http(method, url, headers=None, body=None):
            action = headers["X-TC-Action"]
            actions.append((action, headers, json.loads(body)))
            self.assertTrue(headers["Authorization"].startswith("TC3-HMAC-SHA256 Credential=AKIDtest/"))
            if action == "DescribeRecordList":
                if json.loads(body)["Domain"] == "nas.example.com":
                    return 200, json.dumps({"Response": {"Error": {"Code": "InvalidParameterValue.DomainNotExists", "Message": "domain not exist"}}})
                return 200, json.dumps({"Response": {"Error": {"Code": "ResourceNotFound.NoDataOfRecord", "Message": "none"}}})
            if action == "CreateRecord":
                return 200, json.dumps({"Response": {"RecordId": 123}})
            raise AssertionError(action)
        with mock.patch.object(mod, "http_text", side_effect=fake_http):
            msg = mod.update_a(cfg)
        self.assertIn("已创建", msg)
        self.assertEqual([a[0] for a in actions], ["DescribeRecordList", "DescribeRecordList", "CreateRecord"])
        self.assertEqual(actions[2][2]["SubDomain"], "nas")
        self.assertEqual(actions[2][2]["RecordLine"], "默认")

    def test_acme_auth_cleanup_roundtrip_cloudflare(self):
        cfg = {"provider": "cloudflare", "username": "a" * 32, "secret": "token"}
        deleted = []
        def fake_http(method, url, headers=None, body=None):
            if method == "POST":
                return 200, json.dumps({"success": True, "result": {"id": "txt-1"}})
            if method == "DELETE":
                deleted.append(url)
                return 200, json.dumps({"success": True})
            raise AssertionError((method, url))
        env = {"CERTBOT_DOMAIN": "nas.example.com", "CERTBOT_VALIDATION": "token-123"}
        with mock.patch.object(mod, "http_text", side_effect=fake_http), mock.patch.dict(os.environ, env, clear=False):
            state = mod.acme_auth(cfg)
            self.assertEqual(state["record_id"], "txt-1")
            os.environ["CERTBOT_AUTH_OUTPUT"] = json.dumps(state)
            mod.acme_cleanup(cfg)
        self.assertTrue(any("/dns_records/txt-1" in u for u in deleted))


if __name__ == "__main__":
    unittest.main()
