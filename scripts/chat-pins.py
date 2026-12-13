#!/usr/bin/env python3
"""Render Android pin sets from approved local PEM certificates and public keys."""
import argparse
import base64
import hashlib
from pathlib import Path
import subprocess
from xml.etree import ElementTree as ET


def openssl(data, *args):
    return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE,
                          check=True).stdout


def spki(path, host):
    data = path.read_bytes().strip()
    if data.count(b"-----BEGIN ") != 1:
        raise ValueError(f"{path} must contain one public key or leaf certificate")
    if data.startswith(b"-----BEGIN CERTIFICATE-----"):
        result = subprocess.run(["openssl", "x509", "-noout", "-checkhost", host],
                                input=data, stdout=subprocess.PIPE)
        if result.returncode or b"does match certificate" not in result.stdout:
            raise ValueError(f"{path} does not cover {host}")
        data = openssl(data, "x509", "-pubkey", "-noout")
    elif not data.startswith(b"-----BEGIN PUBLIC KEY-----"):
        raise ValueError(f"{path} must be a public key or leaf certificate")
    der = openssl(data, "pkey", "-pubin", "-outform", "DER")
    return base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


def render(production, staging):
    config = ET.parse(Path(__file__).resolve().parents[1] /
                      "app/src/main/res/xml/network_security_config.xml").getroot()
    if config.find("domain-config") is not None:
        raise ValueError("Review existing domain policies before replacing pins")
    for host, paths in (("chat.krotri.app", production), ("chat.staging.krotri.app", staging)):
        domain = ET.SubElement(config, "domain-config")
        ET.SubElement(domain, "domain").text = host
        pins = ET.SubElement(domain, "pin-set")
        active, backup = (spki(path, host) for path in paths)
        if active == backup:
            raise ValueError(f"{host} needs a distinct backup public key")
        for value in (active, backup):
            ET.SubElement(pins, "pin", digest="SHA-256").text = value
    ET.indent(config, "    ")
    return ET.tostring(config, encoding="unicode")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("--production", "--staging"):
        parser.add_argument(option, type=Path, nargs=2, required=True, metavar=("ACTIVE", "BACKUP"))
    args = parser.parse_args()
    try:
        print(render(args.production, args.staging))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
