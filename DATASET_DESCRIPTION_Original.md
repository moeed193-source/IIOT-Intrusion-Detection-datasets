# Dataset Description: Original Datasets (ToN-IoT and X-IIoTID)

Two public network-intrusion datasets for IoT/IIoT security research, provided in their original (raw, unscaled) form.

| | ToN-IoT (network) | X-IIoTID |
|---|---|---|
| File | `Origional Datasets.zip` → `ton_iot.csv` | `Origional Datasets.zip` → `X-IIoTID Dataset.csv` |
| Records | 211,043 | 902,920 |
| Columns | 44 (42 features + 2 targets) | 40 (39 features + 1 target) |
| Targets | `label` (binary), `type` (10 classes) | `Label` (34 classes) |
| Feature values | raw | raw |
| Missing values | none (missing fields encoded as `-`) | 26 NaN, 20 `inf` |
| Task | binary and multi-class intrusion detection | multi-class intrusion detection |

The hybrid datasets built from these two files are described in [`DATASET_DESCRIPTION_Hybrid.md`](DATASET_DESCRIPTION_Hybrid.md).

---

## 1. ToN-IoT (network traffic)

### About
Connection-level records of IoT/IIoT network traffic generated on a realistic testbed and labelled as normal or one of nine attack types. Each row is one network connection, with flow statistics plus DNS, SSL and HTTP protocol fields.

### Class distribution
Binary target `label`: **0 = normal** (50,000), **1 = attack** (161,043).

| type | Records | % |
|---|---:|---:|
| normal | 50,000 | 23.69 |
| backdoor | 20,000 | 9.48 |
| ddos | 20,000 | 9.48 |
| dos | 20,000 | 9.48 |
| injection | 20,000 | 9.48 |
| password | 20,000 | 9.48 |
| ransomware | 20,000 | 9.48 |
| scanning | 20,000 | 9.48 |
| xss | 20,000 | 9.48 |
| mitm | 1,043 | 0.49 |

### Data dictionary

| # | Column | Type | Description |
|--:|---|---|---|
| 1 | `src_ip` | string | Source IP address |
| 2 | `src_port` | int | Source port |
| 3 | `dst_ip` | string | Destination IP address |
| 4 | `dst_port` | int | Destination port |
| 5 | `proto` | string | Transport protocol (`tcp`, `udp`, `icmp`) |
| 6 | `service` | string | Application protocol detected (dns, http, ssl, ftp, smb, gssapi, dce_rpc…); `-` if none |
| 7 | `duration` | float | Connection duration in seconds |
| 8 | `src_bytes` | int | Payload bytes sent by the originator |
| 9 | `dst_bytes` | int | Payload bytes sent by the responder |
| 10 | `conn_state` | string | Connection state (S0, SF, REJ, OTH, SH, S1, S3, SHR, RSTR, RSTRH, RSTO, S2, RSTOS0) |
| 11 | `missed_bytes` | int | Bytes missed (packet loss) in the connection |
| 12 | `src_pkts` | int | Number of packets sent by the originator |
| 13 | `src_ip_bytes` | int | Total IP-level bytes sent by the originator |
| 14 | `dst_pkts` | int | Number of packets sent by the responder |
| 15 | `dst_ip_bytes` | int | Total IP-level bytes sent by the responder |
| 16 | `dns_query` | string | DNS query name; `-` if not DNS |
| 17 | `dns_qclass` | int | DNS query class |
| 18 | `dns_qtype` | int | DNS query type |
| 19 | `dns_rcode` | int | DNS response code |
| 20 | `dns_AA` | string | DNS authoritative answer flag (T/F) |
| 21 | `dns_RD` | string | DNS recursion desired flag (T/F) |
| 22 | `dns_RA` | string | DNS recursion available flag (T/F) |
| 23 | `dns_rejected` | string | Whether the DNS query was rejected (T/F) |
| 24 | `ssl_version` | string | SSL/TLS version |
| 25 | `ssl_cipher` | string | SSL/TLS cipher suite |
| 26 | `ssl_resumed` | string | Whether the SSL session was resumed (T/F) |
| 27 | `ssl_established` | string | Whether the SSL connection was established (T/F) |
| 28 | `ssl_subject` | string | SSL certificate subject |
| 29 | `ssl_issuer` | string | SSL certificate issuer |
| 30 | `http_trans_depth` | string | HTTP transaction depth in the pipeline |
| 31 | `http_method` | string | HTTP method (GET, POST, …) |
| 32 | `http_uri` | string | HTTP request URI |
| 33 | `http_version` | string | HTTP version |
| 34 | `http_request_body_len` | int | HTTP request body length (bytes) |
| 35 | `http_response_body_len` | int | HTTP response body length (bytes) |
| 36 | `http_status_code` | int | HTTP response status code |
| 37 | `http_user_agent` | string | HTTP User-Agent header |
| 38 | `http_orig_mime_types` | string | MIME types of the request body |
| 39 | `http_resp_mime_types` | string | MIME types of the response body |
| 40 | `weird_name` | string | Name of the anomaly/“weird” event reported by the monitor |
| 41 | `weird_addl` | string | Additional information about the weird event |
| 42 | `weird_notice` | string | Whether the weird event raised a notice (T/F) |
| 43 | `label` | int | **Binary target**: `0` = normal, `1` = attack |
| 44 | `type` | string | **Multi-class target**: `normal` or attack category |

## 2. X-IIoTID

### About
Packet/flow-statistics dataset for IoT/IIoT intrusion detection containing benign traffic and 33 attack classes (DoS/DDoS floods, Mirai variants, reconnaissance, spoofing, web attacks, brute force, malware). Features are protocol flags, packet counts, and packet-size/timing statistics.

### Class distribution (34 classes)

| Label | Records | % |
|---|---:|---:|
| DDOS-ICMP_FLOOD | 137,980 | 15.28 |
| DDOS-UDP_FLOOD | 104,015 | 11.52 |
| DDOS-TCP_FLOOD | 86,154 | 9.54 |
| DDOS-PSHACK_FLOOD | 78,607 | 8.71 |
| DDOS-SYN_FLOOD | 78,375 | 8.68 |
| DDOS-RSTFINFLOOD | 77,919 | 8.63 |
| DDOS-SYNONYMOUSIP_FLOOD | 69,009 | 7.64 |
| DOS-UDP_FLOOD | 64,046 | 7.09 |
| DOS-TCP_FLOOD | 51,080 | 5.66 |
| DOS-SYN_FLOOD | 39,023 | 4.32 |
| BENIGN | 20,882 | 2.31 |
| MIRAI-GREETH_FLOOD | 19,001 | 2.10 |
| MIRAI-UDPPLAIN | 16,997 | 1.88 |
| MIRAI-GREIP_FLOOD | 14,471 | 1.60 |
| DDOS-ICMP_FRAGMENTATION | 8,582 | 0.95 |
| VULNERABILITYSCAN | 7,279 | 0.81 |
| MITM-ARPSPOOFING | 5,880 | 0.65 |
| DDOS-UDP_FRAGMENTATION | 5,570 | 0.62 |
| DDOS-ACK_FRAGMENTATION | 5,465 | 0.61 |
| DNS_SPOOFING | 3,438 | 0.38 |
| RECON-HOSTDISCOVERY | 2,546 | 0.28 |
| RECON-OSSCAN | 1,832 | 0.20 |
| RECON-PORTSCAN | 1,667 | 0.18 |
| DOS-HTTP_FLOOD | 1,335 | 0.15 |
| DDOS-HTTP_FLOOD | 535 | 0.06 |
| DDOS-SLOWLORIS | 479 | 0.05 |
| DICTIONARYBRUTEFORCE | 253 | 0.03 |
| BROWSERHIJACKING | 122 | 0.01 |
| SQLINJECTION | 107 | 0.01 |
| COMMANDINJECTION | 90 | 0.01 |
| BACKDOOR_MALWARE | 67 | 0.01 |
| XSS | 58 | 0.01 |
| RECON-PINGSWEEP | 31 | 0.00 |
| UPLOADING_ATTACK | 25 | 0.00 |

### Data dictionary

| # | Column | Type | Description |
|--:|---|---|---|
| 1 | `Header_Length` | int | Header length of the packet/flow (bytes) |
| 2 | `Protocol Type` | int | IP protocol number (6 = TCP, 17 = UDP, 1 = ICMP, 47 = GRE, 0 = other) |
| 3 | `Time_To_Live` | int | IP Time-To-Live value |
| 4 | `Rate` | float | Packet rate (packets per second) |
| 5 | `fin_flag_number` | float | TCP FIN flag (0/1) |
| 6 | `syn_flag_number` | float | TCP SYN flag (0/1) |
| 7 | `rst_flag_number` | float | TCP RST flag (0/1) |
| 8 | `psh_flag_number` | float | TCP PSH flag (0/1) |
| 9 | `ack_flag_number` | float | TCP ACK flag (0/1) |
| 10 | `ece_flag_number` | float | TCP ECE flag (0/1) |
| 11 | `cwr_flag_number` | float | TCP CWR flag (0/1) |
| 12 | `ack_count` | int | Number of packets with ACK flag in the window |
| 13 | `syn_count` | int | Number of packets with SYN flag in the window |
| 14 | `fin_count` | int | Number of packets with FIN flag in the window |
| 15 | `rst_count` | int | Number of packets with RST flag in the window |
| 16 | `HTTP` | int | HTTP protocol present (0/1) |
| 17 | `HTTPS` | int | HTTPS protocol present (0/1) |
| 18 | `DNS` | int | DNS protocol present (0/1) |
| 19 | `Telnet` | int | Telnet protocol present (0/1) |
| 20 | `SMTP` | int | SMTP protocol present (0/1) |
| 21 | `SSH` | int | SSH protocol present (0/1) |
| 22 | `IRC` | int | IRC protocol present (0/1) |
| 23 | `TCP` | int | TCP protocol present (0/1) |
| 24 | `UDP` | int | UDP protocol present (0/1) |
| 25 | `DHCP` | int | DHCP protocol present (0/1) |
| 26 | `ARP` | int | ARP protocol present (0/1) |
| 27 | `ICMP` | int | ICMP protocol present (0/1) |
| 28 | `IGMP` | int | IGMP protocol present (0/1) |
| 29 | `IPv` | int | IP protocol present (0/1) |
| 30 | `LLC` | int | Logical Link Control present (0/1) |
| 31 | `Tot sum` | int | Sum of packet lengths in the window |
| 32 | `Min` | int | Minimum packet length in the window |
| 33 | `Max` | int | Maximum packet length in the window |
| 34 | `AVG` | int | Average packet length in the window |
| 35 | `Std` | int | Standard deviation of packet lengths in the window |
| 36 | `Tot size` | int | Packet size |
| 37 | `IAT` | float | Inter-arrival time between packets |
| 38 | `Number` | int | Number of packets in the window |
| 39 | `Variance` | int | Variance of packet lengths in the window |
| 40 | `Label` | string | **Target**: `BENIGN` or attack class (34 classes) |

---

## Data quality notes

- **Duplicates:** `ton_iot.csv` has 20,569 duplicated rows (9.7%); `X-IIoTID Dataset.csv` has 369,254 (40.9%). Deduplicate before splitting train/test to avoid leakage.
- **Missing placeholders (ToN-IoT):** absent protocol fields are stored as `-` or `0`; `ssl_*`, `http_*` and `weird_*` are over 99% empty.
- **Identifiers (ToN-IoT):** IP addresses and ports identify testbed hosts; consider dropping them for generalisation experiments.
- **Class imbalance:** ToN-IoT `mitm` has 1,043 records; X-IIoTID ranges from 137,980 down to 25 (`UPLOADING_ATTACK`).
- **Missing / infinite values (X-IIoTID):** 13 NaN in each of `Std` and `Variance`, and 20 `inf` in `Rate`.

## Files

Both original datasets are in one archive in this repository: `Origional Datasets.zip` (22 MB). It contains `ton_iot.csv`, `X-IIoTID Dataset.csv` and a copy of this description file.

## Quick start

```python
import zipfile
import pandas as pd

def read_zip_csv(zip_path, name_contains=""):
    """Read a CSV stored inside a zip file."""
    with zipfile.ZipFile(zip_path) as z:
        name = next(n for n in z.namelist()
                    if n.lower().endswith(".csv") and name_contains.lower() in n.lower())
        with z.open(name) as f:
            return pd.read_csv(f)

ton = read_zip_csv("Origional Datasets.zip", "ton_iot")
X, y_bin, y_multi = ton.drop(columns=["label", "type"]), ton["label"], ton["type"]

xi = read_zip_csv("Origional Datasets.zip", "X-IIoTID")
xi = xi.replace([float("inf"), float("-inf")], pd.NA).dropna()
Xi, yi = xi.drop(columns=["Label"]), xi["Label"]
```

## Source and citation

- **ToN-IoT:** Moustafa, N. (2021). *A new distributed architecture for evaluating AI-based security systems at the edge: Network TON_IoT datasets.* Sustainable Cities and Society, 72, 102994.
- **X-IIoTID:** Al-Hawawreh, M., Sitnikova, E., & Aboutorab, N. (2022). *X-IIoTID: A connectivity-agnostic and device-agnostic intrusion data set for industrial Internet of Things.* IEEE Internet of Things Journal, 9(5), 3962–3977.

## License and usage

Original datasets belong to their respective authors and are redistributed here for **academic and research purposes only**; please cite the original papers and follow their licence terms.

## Maintainer

Abdul Moeed
