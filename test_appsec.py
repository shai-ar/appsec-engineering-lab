import unittest
from appsec import can_read,render_title,allowed_origin
class SecurityTests(unittest.TestCase):
    def test_isolation(self):
        self.assertTrue(can_read("a","u",{"tenant":"a","owner":"u"}))
        self.assertFalse(can_read("b","u",{"tenant":"a","owner":"u"}))
        self.assertFalse(can_read("a","v",{"tenant":"a","owner":"u"}))
    def test_encoding(self):
        self.assertEqual(render_title("<script>"),"<h1>&lt;script&gt;</h1>")
    def test_origin(self):
        self.assertTrue(allowed_origin("https://api.example.com/x"))
        for url in ["http://api.example.com","https://api.example.com.evil.test","https://u@api.example.com","https://api.example.com:444"]:
            self.assertFalse(allowed_origin(url))
