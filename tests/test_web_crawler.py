from plugins.web.crawler import WebDiscoveryAdapter

class FakeSession:
    base_url = "http://lab/dvwa/"
    pages = {
        "index.php": '<a href="vulnerabilities/sqli/">SQLi</a><a href="logout.php">out</a>',
        "vulnerabilities/sqli/": '<form method="GET"><input name="id"><input name="Submit"></form>',
    }
    def get(self, path):
        return self.pages.get(path, "")

def test_crawler_finds_endpoint_and_form_skips_logout():
    records = WebDiscoveryAdapter(FakeSession()).discover()
    values = [r["value"] for r in records]
    assert any("sqli" in v for v in values)
    assert any("params=[id,Submit]" in v for v in values)
    assert not any("logout" in v for v in values)
