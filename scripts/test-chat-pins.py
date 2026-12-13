import base64
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from xml.etree import ElementTree as ET

pins = runpy.run_path(str(Path(__file__).with_name("chat-pins.py")))


class ChatPins(unittest.TestCase):
    def test_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key, backup = (Path(tmp) / name for name in ("cert", "public", "backup"))
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes",
                            "-keyout", "/dev/null", "-subj", "/CN=chat.krotri.app",
                            "-addext", "subjectAltName=DNS:chat.krotri.app", "-out", cert], check=True)
            key.write_bytes(pins["openssl"](cert.read_bytes(), "x509", "-pubkey", "-noout"))
            other = pins["openssl"](b"", "genpkey", "-algorithm", "ed25519")
            backup.write_bytes(pins["openssl"](other, "pkey", "-pubout"))
            render = pins["render"]
            xml = ET.fromstring(render([cert, backup], [backup, key]))
            self.assertEqual(xml.find("base-config").get("cleartextTrafficPermitted"), "false")
            self.assertEqual(xml.find(".//certificates").get("src"), "system")
            self.assertEqual([e.text for e in xml.iter("domain")],
                             ["chat.krotri.app", "chat.staging.krotri.app"])
            der = base64.b64decode(key.read_bytes().splitlines()[1])
            digest = base64.b64encode(hashlib.sha256(der).digest()).decode()
            values = [e.text for e in xml.iter("pin")]
            self.assertEqual(values, [digest, values[1], values[1], digest])
            self.assertNotEqual(digest, values[1])
            with self.assertRaisesRegex(ValueError, "distinct"):
                render([cert, key], [backup, key])
            with self.assertRaisesRegex(ValueError, "does not cover"):
                render([key, backup], [cert, backup])


if __name__ == "__main__":
    unittest.main()
