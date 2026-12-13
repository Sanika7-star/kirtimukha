"""26 well-known CVEs (id, name, CVSS v3, ATT&CK technique, tags).
CVSS values are from memory of NVD: re-verify against NVD/CISA KEV before submission."""
import numpy as np
POOL = [
("CVE-2021-44228","Log4Shell",10.0,"T1190",["web","linux","winsrv"]),
("CVE-2022-22965","Spring4Shell",9.8,"T1190",["web"]),
("CVE-2017-5638","Apache Struts RCE",10.0,"T1190",["web"]),
("CVE-2022-26134","Confluence OGNL",9.8,"T1190",["web"]),
("CVE-2018-7600","Drupalgeddon2",9.8,"T1190",["web"]),
("CVE-2021-41773","Apache path traversal",7.5,"T1190",["web","linux"]),
("CVE-2023-34362","MOVEit SQLi",9.8,"T1190",["web"]),
("CVE-2014-6271","Shellshock",9.8,"T1190",["web","linux"]),
("CVE-2014-0160","Heartbleed",7.5,"T1190",["web","linux"]),
("CVE-2021-26855","ProxyLogon",9.8,"T1190",["web","winsrv"]),
("CVE-2021-34473","ProxyShell",9.8,"T1190",["web","winsrv"]),
("CVE-2022-41082","Exchange OWASSRF",8.8,"T1190",["winsrv"]),
("CVE-2019-19781","Citrix ADC traversal",9.8,"T1190",["net","web"]),
("CVE-2018-13379","FortiOS path traversal",9.8,"T1190",["net"]),
("CVE-2019-11510","Pulse Secure file read",10.0,"T1190",["net"]),
("CVE-2017-0144","EternalBlue",8.1,"T1210",["win","winsrv"]),
("CVE-2019-0708","BlueKeep",9.8,"T1210",["win","winsrv"]),
("CVE-2020-0796","SMBGhost",10.0,"T1210",["win","winsrv"]),
("CVE-2021-34527","PrintNightmare",8.8,"T1068",["win","winsrv"]),
("CVE-2022-30190","Follina MSDT",7.8,"T1203",["win"]),
("CVE-2020-1472","Zerologon",10.0,"T1210",["winsrv"]),
("CVE-2021-36942","PetitPotam",5.3,"T1187",["winsrv"]),
("CVE-2021-42278","noPac",7.5,"T1068",["winsrv"]),
("CVE-2021-3156","sudo Baron Samedit",7.8,"T1068",["linux"]),
("CVE-2021-4034","PwnKit",7.8,"T1068",["linux"]),
("CVE-2022-0847","Dirty Pipe",7.8,"T1068",["linux"]),
]
def pick_cve(rng, tag):
    c = [x for x in POOL if tag in x[4]] or POOL
    return c[int(rng.integers(len(c)))]
