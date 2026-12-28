"""The two files of P4b's server (docs/P4B_DESIGN.md, sections 3 and 10), checked statically: each is its profile R
counterpart apart from comments and the one line `proxy_request_buffering off;`, which stands in the R files exactly
once, in /upload. The parser is the one of tests/test_profile_r.py."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_profile_r as R  # noqa: E402

PAIRS = (("nginx_profile_r.conf", "nginx_profile_rb.conf"),
         ("nginx_profile_r_limits.conf", "nginx_profile_rb_limits.conf"))
STREAMING = ("proxy_request_buffering", ["off"])


def without_streaming(items):
    """The tree with every `proxy_request_buffering off;` removed."""
    return [(n, a, None if b is None else without_streaming(b)) for n, a, b in items
            if (n, a) != STREAMING]


class RbFilesTest(unittest.TestCase):
    def test_each_rb_file_is_its_r_file_without_the_streaming_line(self):
        for r_name, rb_name in PAIRS:
            with self.subTest(file=rb_name):
                self.assertEqual(R.parse(R.read(rb_name)), without_streaming(R.parse(R.read(r_name))))

    def test_the_streaming_line_stands_once_in_upload_of_each_r_file(self):
        for r_name, _rb in PAIRS:
            with self.subTest(file=r_name):
                conf = R.Conf(r_name)
                self.assertEqual([a for n, a in R.flat(conf.items) if n == STREAMING[0]], [STREAMING[1]])
                self.assertEqual(R.one(conf.locations[("/upload",)], STREAMING[0]), STREAMING[1])
                self.assertEqual(R.get(conf.locations[("/",)], STREAMING[0]), [])

    def test_the_rb_files_buffer_and_keep_the_rest_of_upload(self):
        for _r, rb_name in PAIRS:
            with self.subTest(file=rb_name):
                conf = R.Conf(rb_name)
                self.assertEqual([n for n, _a in R.flat(conf.items) if n == STREAMING[0]], [])
                self.assertEqual(set(conf.locations), {("/",), ("/upload",)})
                self.assertEqual(R.one(conf.locations[("/upload",)], "client_max_body_size"), ["10m"])
                self.assertEqual(R.one(conf.locations[("/upload",)], "proxy_pass"), ["http://127.0.0.1:8080"])

    def test_the_limits_variant_is_rb_plus_the_deployed_limits(self):
        rb, lim = R.Conf("nginx_profile_rb.conf"), R.Conf("nginx_profile_rb_limits.conf")
        self.assertEqual({n for n, _a in R.flat(rb.items)} & R.LIMIT_NAMES, set())
        self.assertEqual([a for a, _b in R.get(lim.http, "limit_req_zone") + R.get(lim.http, "limit_conn_zone")],
                         R.DEPLOYED_ZONES)

        def without_limits(items):
            return [(n, a, None if b is None else without_limits(b)) for n, a, b in items
                    if n not in R.LIMIT_NAMES]
        self.assertEqual(without_limits(lim.items), rb.items)

    def test_the_check_notices_a_changed_value(self):
        text = R.read("nginx_profile_rb.conf").replace("client_max_body_size 10m;", "client_max_body_size 11m;")
        self.assertNotEqual(text, R.read("nginx_profile_rb.conf"))
        self.assertNotEqual(R.parse(text), without_streaming(R.parse(R.read("nginx_profile_r.conf"))))


if __name__ == "__main__":
    unittest.main()
