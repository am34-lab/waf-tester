import email
import json
import re
import socketserver
import threading
import unittest
import xml.etree.ElementTree as ElementTree
from urllib.parse import unquote, unquote_plus

import app as waf

PAYLOADS = [p for cat, ps in waf.ALL_PAYLOADS.items() if cat not in waf.REQUEST_SHAPES for p in ps]


class EchoHandler(socketserver.StreamRequestHandler):
    def handle(self):
        method, target, _ = self.rfile.readline().decode("latin1").split(" ")
        headers = {}
        while line := self.rfile.readline().decode("latin1").strip():
            name, value = line.split(":", 1)
            headers[name.lower()] = value.strip()
        body = self.rfile.read(int(headers.get("content-length", 0))).decode()
        with self.server.lock:
            self.server.seen.append((method, target, headers, body))
            limited = (len(self.server.seen) > self.server.limit
                       or self.server.reject(target, body))
        status = "403 Forbidden" if limited else "200 OK"
        self.wfile.write(f"HTTP/1.1 {status}\r\nContent-Length: 2\r\n"
                         "Connection: close\r\n\r\nok".encode())


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 64


class WireTest(unittest.TestCase):
    def setUp(self):
        self.server = Server(("127.0.0.1", 0), EchoHandler)
        self.server.seen, self.server.limit = [], float("inf")
        self.server.lock = threading.Lock()
        self.server.reject = lambda target, body: False
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/"
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def send(self, payload, point, method="GET", custom_headers=None):
        url, headers, body = waf.prepare_request(self.url, point, payload, custom_headers or {})
        result = waf.send_request(url, method, headers, body, 5)
        self.assertEqual(result["status"], "passed", (payload[:80], result))
        return self.server.seen[-1]

    def batch(self, **options):
        response = waf.app.test_client().post("/api/test/batch", json={
            "target_url": self.url, "delay": 0, "rate_limit_delay": 0, **options})
        rows = [json.loads(line) for line in response.get_data(as_text=True).splitlines()]
        self.warnings = [row["message"] for row in rows if row["type"] == "warning"]
        return [row for row in rows if row["type"] == "result"]

    def test_payloads_arrive_intact(self):
        for encoding in ("plain", "url", "double-url", "base64", "unicode"):
            for payload in PAYLOADS:
                sent = waf.encode_payload(payload, encoding)
                with self.subTest(encoding=encoding, payload=payload[:60]):
                    method, _, _, body = self.send(sent, "body-param")
                    self.assertEqual(method, "POST")
                    self.assertEqual(body.count("&"), 0)
                    self.assertEqual(unquote_plus(body), "test=" + unquote(sent))

                    _, target, _, _ = self.send(sent, "url-param")
                    query = target.split("?", 1)[1]
                    self.assertEqual(query.count("&"), 0)
                    self.assertEqual(unquote_plus(query), "test=" + unquote(sent))

                    _, target, _, _ = self.send(sent, "url-path")
                    self.assertNotIn("?", target)
                    self.assertEqual(unquote(target).lstrip("/"), unquote(sent).lstrip("/"))

    @staticmethod
    def uploaded_file(request):
        _, _, headers, body = request
        message = email.message_from_string(
            f"Content-Type: {headers['content-type']}\r\n\r\n{body}")
        part, = message.get_payload()
        return part

    def test_structured_bodies_arrive_intact(self):
        for encoding in ("plain", "url", "base64", "unicode"):
            for cat, payloads in waf.ALL_PAYLOADS.items():
                if cat in waf.REQUEST_SHAPES:
                    continue
                for payload in payloads:
                    sent = waf.encode_payload(payload, encoding)
                    seen = {}
                    for point in ("json", "xml", "file"):
                        url, headers, body, _ = waf.build_request(
                            cat, payload, encoding, self.url, point, {})
                        self.assertEqual(waf.send_request(url, "GET", headers, body, 5)["status"], "passed")
                        seen[point] = self.server.seen[-1]
                    with self.subTest(encoding=encoding, payload=payload[:60]):
                        value = json.loads(seen["json"][3])["test"]
                        if isinstance(value, dict):
                            self.assertEqual((cat, value), ("NoSQL Injection", json.loads(payload)))
                        else:
                            self.assertEqual(value, payload if encoding == "unicode" else sent)
                        self.assertEqual(ElementTree.fromstring(seen["xml"][3])[0].text, sent)
                        self.assertEqual(self.uploaded_file(seen["file"]).get_payload(), sent)
                        self.assertEqual(seen["json"][2]["content-type"], "application/json")
                        self.assertEqual(seen["xml"][2]["content-type"], "application/xml")

    def test_xxe_and_uploads_use_their_own_format_once(self):
        encodings = ["plain", "url", "base64"]
        rows = self.batch(categories=["XXE"], encodings=encodings)
        payloads = waf.ALL_PAYLOADS["XXE"]
        self.assertEqual(len(rows), len(payloads))
        self.assertEqual([seen[3] for seen in self.server.seen[1:-1]], payloads)
        self.assertEqual({seen[2]["content-type"] for seen in self.server.seen}, {"application/xml"})

        self.server.seen.clear()
        self.batch(categories=["File Upload"], encodings=encodings, injection_point="header")
        files = [self.uploaded_file(seen) for seen in self.server.seen]
        # Not get_filename(): newer Python versions drop the directory part
        names = [re.search('filename="(.*)"', seen[3])[1] for seen in self.server.seen]
        self.assertEqual(names, ["hello.txt", *waf.ALL_PAYLOADS["File Upload"], "hello.txt"])
        self.assertEqual(files[1].get_content_type(), "image/png")

        self.server.seen.clear()
        self.batch(categories=["WP-ShellUpload"], encodings=encodings)
        files = [self.uploaded_file(seen) for seen in self.server.seen]
        self.assertEqual([f.get_payload() for f in files[1:-1]], waf.ALL_PAYLOADS["WP-ShellUpload"])
        self.assertEqual({f.get_filename() for f in files[1:-1]}, {"shell.php"})
        self.assertEqual(self.warnings, [])

    def test_traversal_is_not_normalized(self):
        for payload in ("..%2f..%2fetc", "%2e%2e/%2e%2e/etc", "a/../../etc", "..%252fetc"):
            target = self.send(payload, "url-path")[1]
            self.assertEqual(target.upper(), "/" + payload.upper())
        self.batch(categories=["WP-PathTraversal"], method="GET")
        self.assertIn("/../../../wp-config.php", [seen[1] for seen in self.server.seen])

    def test_method_all_sends_both_get_and_post(self):
        # No-body points get both GET and POST; body points collapse to one POST
        rows = self.batch(categories=["SSI"], method="all", injection_point="all")
        by_point = {}
        for r in rows:
            by_point.setdefault(r["injection_point"], set()).add(r["method"])
        self.assertEqual(by_point["url-param"], {"GET", "POST"})
        self.assertEqual(by_point["url-path"], {"GET", "POST"})
        self.assertEqual(by_point["header"], {"GET", "POST"})
        self.assertEqual(by_point["cookie"], {"GET", "POST"})
        self.assertEqual(by_point["body-param"], {"POST"})
        self.assertEqual(by_point["json"], {"POST"})
        self.assertEqual(by_point["file"], {"POST"})
        # No request was actually sent as GET with a body
        for seen in self.server.seen:
            if seen[0] == "GET":
                self.assertEqual(seen[3], "")

    def test_method_all_keeps_path_shapes_on_get(self):
        rows = self.batch(categories=["WP-PathTraversal", "XXE"], method="all")
        methods = {r["category"]: {x["method"] for x in rows if x["category"] == r["category"]}
                   for r in rows}
        self.assertEqual(methods["WP-PathTraversal"], {"GET"})
        self.assertEqual(methods["XXE"], {"POST"})  # XML body coerces to POST

    def test_wordpress_path_tests_are_always_get(self):
        for method in ("GET", "POST", "PUT"):
            self.server.seen.clear()
            self.batch(categories=["WP-Enumeration", "WP-PathTraversal", "WP-PluginExploit"],
                       method=method)
            methods = {seen[0] for seen in self.server.seen}
            self.assertEqual(methods, {"GET"}, method)

    def test_wordpress_bodies_are_sent_when_method_is_get(self):
        self.batch(categories=["WP-XMLRPC", "WP-LoginBrute"], method="GET")
        self.assertEqual({seen[0] for seen in self.server.seen}, {"POST"})
        self.assertTrue(all(seen[3] for seen in self.server.seen))

    def test_new_shape_categories(self):
        # GraphQL and prototype pollution go as raw JSON bodies to the target
        for cat, ctype in (("GraphQL", "application/json"), ("Prototype Pollution", "application/json")):
            self.server.seen.clear()
            self.batch(categories=[cat], method="GET")
            baseline = waf.BASELINE_PAYLOADS[waf.REQUEST_SHAPES[cat]]
            sent = [seen for seen in self.server.seen
                    if seen[0] == "POST" and seen[3] != baseline]
            self.assertEqual([seen[3] for seen in sent], waf.ALL_PAYLOADS[cat])
            self.assertEqual({seen[2]["content-type"] for seen in sent}, {ctype})

    def test_http_header_category(self):
        self.server.seen.clear()
        self.batch(categories=["HTTP Header"], method="GET")
        attacks = [seen for seen in self.server.seen
                   if seen[2].get("x-test") != "hello"]  # drop the baseline
        # Each payload "Name: value" becomes that request header
        for payload, seen in zip(waf.ALL_PAYLOADS["HTTP Header"], attacks):
            name, _, value = payload.partition(":")
            self.assertEqual(seen[2].get(name.strip().lower()), value.strip())

    def test_evasion_encodings_change_the_payload(self):
        self.assertEqual(waf.encode_payload("SELECT 1=1", "mixed-case"), "sElEcT 1=1")
        self.assertEqual(waf.encode_payload("a b c", "whitespace"), "a\tb\tc")
        self.assertEqual(waf.encode_payload("<x>", "html-entity"), "&#60;&#120;&#62;")
        # The transformed value must still reach the body intact
        for encoding in ("mixed-case", "whitespace", "html-entity"):
            for payload in PAYLOADS:
                sent = waf.encode_payload(payload, encoding)
                with self.subTest(encoding=encoding, payload=payload[:60]):
                    _, _, _, body = self.send(sent, "body-param")
                    self.assertEqual(unquote_plus(body), "test=" + unquote(sent))

    def test_user_agent(self):
        self.assertEqual(self.send("x", "url-param")[2]["user-agent"], waf.BROWSER_USER_AGENT)
        custom = self.send("x", "url-param", custom_headers={"user-agent": "mine"})
        self.assertEqual(custom[2]["user-agent"], "mine")
        self.server.seen.clear()
        self.batch(categories=["AWS-BotControl-UA"], custom_headers={"user-agent": "mine"})
        agents = [seen[2]["user-agent"] for seen in self.server.seen]
        self.assertIn("httpx", agents)
        self.assertNotIn("mine", agents)

    def test_rate_limit_default_exceeds_template_threshold(self):
        self.server.limit = 2000
        rows = self.batch(categories=["AWS-RateLimit"])
        self.assertEqual([row["index"] for row in rows], list(range(1, 2201)))
        self.assertEqual(sum(row["status"] == "blocked" for row in rows), 201)  # +1 baseline

    def test_all_injection_points(self):
        self.server.reject = lambda target, body: body.startswith('{"test"') and "exec" in body
        rows = self.batch(categories=["SSI", "XXE", "Legit-Names"],
                          encodings=["plain", "url"], injection_point="all")
        def count(cat, point):
            return sum(row["category"] == cat and row["injection_point"] == point for row in rows)
        for point in waf.INJECTION_POINTS:
            encodings = 2 if point in waf.URL_ENCODED_POINTS else 1
            self.assertEqual(count("SSI", point), 4 * encodings, point)
            self.assertEqual(count("Legit-Names", point), 6, point)
        self.assertEqual(count("XXE", ""), 6)
        self.assertEqual({row["injection_point"] for row in rows if row["status"] == "blocked"}, {"json"})
        self.assertEqual([row["index"] for row in rows], list(range(1, len(rows) + 1)))
        self.assertEqual(self.warnings, [])

        rows = self.batch(categories=["SSI"], encodings=["url"], injection_point="all")
        self.assertEqual({row["encoding"] for row in rows if row["injection_point"] == "json"}, {"plain"})

    def test_all_injection_points_judges_each_point_separately(self):
        self.server.reject = lambda target, body: body.startswith("<root>")
        rows = self.batch(categories=["SSI"], injection_point="all")
        self.assertEqual({row["injection_point"] for row in rows if row["status"] == "error"}, {"xml"})
        self.assertEqual(len(self.warnings), 1)

        self.server.reject = lambda target, body: False
        self.server.limit = len(self.server.seen) + 20
        self.batch(categories=["SSI"], injection_point="all")
        self.assertIn("during the test", self.warnings[-1])

    def test_blocks_shared_with_harmless_requests_are_errors(self):
        self.server.reject = lambda target, body: target == "/wp-login.php"
        rows = self.batch(categories=["WP-LoginBrute", "SSI"])
        self.assertEqual({row["status"] for row in rows if row["category"] == "WP-LoginBrute"}, {"error"})
        self.assertEqual({row["status"] for row in rows if row["category"] == "SSI"}, {"passed"})
        self.assertEqual(len(self.warnings), 1)
        self.assertIn("already rejected", self.warnings[0])

    def test_warns_when_ip_gets_blocked_during_the_test(self):
        self.server.limit = 3
        self.batch(categories=["SSI"])
        self.assertEqual(len(self.warnings), 1)
        self.assertIn("during the test", self.warnings[0])

    def test_legitimate_requests(self):
        self.server.reject = lambda target, body: "Brien" in body or "exec" in body
        rows = self.batch(categories=["SSI", *waf.LEGIT_PAYLOADS], encodings=["plain", "base64"])
        legit = [row for row in rows if row["category"] in waf.LEGIT_PAYLOADS]
        self.assertEqual(rows[:len(legit)], legit)
        self.assertEqual(len(legit), sum(map(len, waf.LEGIT_PAYLOADS.values())))
        self.assertEqual([row["payload"] for row in legit if row["status"] == "blocked"], ["O'Brien"])
        self.server.reject = lambda target, body: False
        for point in ("header", "cookie", "url-param", "url-path", "json", "xml", "file"):
            rows = self.batch(categories=list(waf.LEGIT_PAYLOADS), injection_point=point)
            self.assertEqual({row["status"] for row in rows}, {"passed"}, point)
        self.assertEqual(self.warnings, [])


class ClassificationTest(unittest.TestCase):
    def test_classification(self):
        cases = [
            (403, "", {}, "blocked"),
            (429, "", {}, "blocked"),
            (202, "", {"X-Amzn-Waf-Action": "challenge"}, "blocked"),
            (405, "", {"x-amzn-waf-action": "captcha"}, "blocked"),
            (200, "The requested URL was rejected. Please consult", {}, "blocked"),
            (503, "Attention Required! | Cloudflare", {}, "blocked"),
            (500, "Internal Server Error", {}, "error"),
            (502, "", {}, "error"),
            (0, "", {}, "error"),
            (200, "Your card was denied", {}, "passed"),
            (302, "", {}, "passed"),
            (405, "", {}, "passed"),
        ]
        for status, body, headers, expected in cases:
            with self.subTest(status=status, body=body, headers=headers):
                self.assertEqual(waf.classify_response(status, body, headers)[0], expected)

    def test_unicode_encoding(self):
        self.assertEqual(waf.encode_payload("<é😀", "unicode"), "\\u003c\\u00e9\\ud83d\\ude00")

    def test_report_rate_ignores_errors_and_rate_limit(self):
        results = [{"category": "XSS", "status": s} for s in ("blocked", "passed", "error")]
        results += [{"category": "AWS-RateLimit", "status": "passed"}] * 5
        results += [{"category": "Legit-Names", "status": s} for s in ("blocked", "passed", "passed", "passed")]
        report = waf.app.test_client().post("/api/report", json={"results": results}).get_json()
        self.assertEqual(report["summary"]["block_rate"], 50.0)
        self.assertEqual(report["summary"]["false_positive_rate"], 25.0)
        self.assertEqual(len(report["passed_details"]), 1)


if __name__ == "__main__":
    unittest.main()
