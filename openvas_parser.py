# openvas_parser.py
import xml.etree.ElementTree as ET

def parse_openvas_report(file_path):
    tree = ET.parse(file_path)
    root = tree.getroot()

    results = []

    for result in root.findall(".//result"):
        data = {
            "scanner": "OpenVAS",
            "host": result.findtext("host"),
            "port": result.findtext("port"),
            "name": result.findtext("name"),
            "severity": result.findtext("severity")
        }
        results.append(data)

    return results