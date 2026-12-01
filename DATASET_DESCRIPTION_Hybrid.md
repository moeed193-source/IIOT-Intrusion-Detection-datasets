# Dataset Description: Hybrid Datasets (Hybrid TON and Hybrid XTON)

Two hybrid network-intrusion datasets built from the original ToN-IoT and X-IIoTID datasets (described in [`DATASET_DESCRIPTION_Original.md`](DATASET_DESCRIPTION_Original.md)).

| | Hybrid TON | Hybrid XTON |
|---|---|---|
| File | `Hybriad TON Dataset.zip` → `Hybrid TON Dataset.csv` | `Hybrid.XTON.Dataset.zip` *(GitHub Release v1.0)* |
| Built from | ToN-IoT | X-IIoTID |
| Records | 46,500 | 299,999 |
| Columns | 48 (45 features + 3 targets) | 91 (88 features + 3 targets) |
| Targets | `label`, `binary_label`, `type` | `label` (34 ids), `binary_label`, `type` |
| Feature values | standardised (z-score) | standardised (z-score) |

---

## Overview

The hybrid datasets combine three ingredients:

1. **Original records**: a balanced sample of benign and attack records from the original dataset.
2. **Synthetic attacks**: newly generated records for attack families not present in the original data.
3. **Mutated attacks**: variants of existing attacks altered to evade detection (for example slower rates or unusual flag combinations).

All numeric features are **standardised (z-scores)**, and additional engineered features were added. The original (unscaled) feature values are therefore not stored in these files.

## 1. Hybrid TON

### About
46,500 records derived from ToN-IoT: 10,000 normal, 10,000 original attacks (nine ToN-IoT attack types), 24,000 synthetic attacks and 2,500 mutated attacks. Raw connection fields were converted into numeric features (categorical fields label-encoded, `has_*` indicator flags, ratios and rates) and standardised.

### Class distribution

Binary target: **0 = normal** (10,000), **1 = attack** (36,500).

| type | Source | Records | % |
|---|---|---:|---:|
| synthetic_dns_tunneling | Synthetic | 20,000 | 43.01 |
| normal | Original (benign) | 10,000 | 21.51 |
| synthetic_encrypted_c2 | Synthetic | 4,000 | 8.60 |
| ddos | Original (attack) | 1,396 | 3.00 |
| scanning | Original (attack) | 1,372 | 2.95 |
| injection | Original (attack) | 1,349 | 2.90 |
| password | Original (attack) | 1,318 | 2.83 |
| dos | Original (attack) | 1,288 | 2.77 |
| backdoor | Original (attack) | 1,213 | 2.61 |
| xss | Original (attack) | 1,012 | 2.18 |
| ransomware | Original (attack) | 987 | 2.12 |
| mutation_slow_rate | Mutated | 500 | 1.08 |
| mutation_amplification | Mutated | 500 | 1.08 |
| mutation_protocol_abuse | Mutated | 500 | 1.08 |
| mutation_service_scan | Mutated | 500 | 1.08 |
| mutation_http_injection | Mutated | 500 | 1.08 |
| mitm | Original (attack) | 65 | 0.14 |

### Data dictionary (all feature columns are standardised)

| # | Column | Description |
|--:|---|---|
| 1 | `duration` | Connection duration |
| 2 | `src_bytes` | Bytes sent by the originator |
| 3 | `dst_bytes` | Bytes sent by the responder |
| 4 | `total_bytes` | Total bytes (src + dst) *(engineered)* |
| 5 | `byte_ratio` | Ratio of source to destination bytes *(engineered)* |
| 6 | `src_pkts` | Packets sent by the originator |
| 7 | `dst_pkts` | Packets sent by the responder |
| 8 | `total_pkts` | Total packets (src + dst) *(engineered)* |
| 9 | `pkt_ratio` | Ratio of source to destination packets *(engineered)* |
| 10 | `avg_src_pkt_size` | Average source packet size *(engineered)* |
| 11 | `avg_dst_pkt_size` | Average destination packet size *(engineered)* |
| 12 | `bytes_per_sec` | Throughput in bytes per second *(engineered)* |
| 13 | `pkts_per_sec` | Packet rate per second *(engineered)* |
| 14 | `proto_encoded` | Transport protocol (label-encoded) |
| 15 | `src_port` | Source port |
| 16 | `dst_port` | Destination port |
| 17 | `src_is_well_known` | Source port is a well-known port *(engineered flag)* |
| 18 | `dst_is_well_known` | Destination port is a well-known port *(engineered flag)* |
| 19 | `conn_state_encoded` | Connection state (label-encoded) |
| 20 | `service_encoded` | Detected service (label-encoded) |
| 21 | `has_dns_query` | A DNS query is present *(engineered flag)* |
| 22 | `dns_AA` | DNS authoritative-answer flag |
| 23 | `dns_RD` | DNS recursion-desired flag |
| 24 | `dns_RA` | DNS recursion-available flag |
| 25 | `dns_rejected` | DNS query rejected flag |
| 26 | `dns_qclass` | DNS query class |
| 27 | `dns_qtype` | DNS query type |
| 28 | `dns_rcode` | DNS response code |
| 29 | `has_http` | HTTP activity is present *(engineered flag)* |
| 30 | `http_method_encoded` | HTTP method (label-encoded) |
| 31 | `http_trans_depth` | HTTP transaction depth |
| 32 | `http_request_body_len` | HTTP request body length |
| 33 | `http_response_body_len` | HTTP response body length |
| 34 | `http_status_code` | HTTP status code |
| 35 | `http_status_2xx` | Status code in 2xx range *(engineered flag)* |
| 36 | `http_status_3xx` | Status code in 3xx range *(engineered flag)* |
| 37 | `http_status_4xx` | Status code in 4xx range *(engineered flag)* |
| 38 | `http_status_5xx` | Status code in 5xx range *(engineered flag)* |
| 39 | `has_http_mime` | HTTP MIME type present *(engineered flag)* |
| 40 | `has_ssl` | SSL/TLS activity is present *(engineered flag)* |
| 41 | `ssl_resumed` | SSL session resumed |
| 42 | `ssl_established` | SSL connection established |
| 43 | `ssl_version_encoded` | SSL/TLS version (label-encoded) |
| 44 | `has_weird_event` | A weird/anomaly event was logged *(engineered flag)* |
| 45 | `has_weird_notice` | The weird event raised a notice *(engineered flag)* |
| 46 | `label` | **Binary target**: `0` = normal, `1` = attack (identical to `binary_label`) |
| 47 | `binary_label` | **Binary target**: `0` = normal, `1` = attack |
| 48 | `type` | **Class name**: `normal`, original attack type, or synthetic/mutated attack type |

## 2. Hybrid XTON

### About
299,999 records derived from X-IIoTID: 88,235 benign, 88,235 original attacks (33 attack classes) and 123,529 synthetic/mutated attacks (seven families, 17,647 records each). It keeps the 39 original X-IIoTID features (standardised) and adds 49 engineered features covering flag ratios, flood indicators, protocol mix, packet-size dispersion and TTL/header anomalies.

### Class distribution

Binary target: **0 = benign** (88,235), **1 = attack** (211,764).

| type | Source | Records | % |
|---|---|---:|---:|
| *(empty)* | Original (benign + attack) | 176,470 | 58.82 |
| mutation_flag_combo_abuse | Mutated | 17,647 | 5.88 |
| synthetic_iot_recon | Synthetic | 17,647 | 5.88 |
| mutation_count_amplification | Mutated | 17,647 | 5.88 |
| synthetic_mirai_variant | Synthetic | 17,647 | 5.88 |
| mutation_slow_low_flood | Mutated | 17,647 | 5.88 |
| mutation_rate_burst | Mutated | 17,647 | 5.88 |
| mutation_protocol_pivot | Mutated | 17,647 | 5.88 |

### Label ids (`label`)
Ids follow the alphabetical order of the 34 original X-IIoTID class names. **All synthetic/mutated records have `label = 1`, the same id as BENIGN**, so use `binary_label` and `type` to tell them apart (see notes).

| label id | Class (original X-IIoTID) | Original records in hybrid set |
|--:|---|---:|
| 0 | BACKDOOR_MALWARE | 16 |
| 1 | BENIGN | 88,235 |
| 2 | BROWSERHIJACKING | 25 |
| 3 | COMMANDINJECTION | 15 |
| 4 | DDOS-ACK_FRAGMENTATION | 949 |
| 5 | DDOS-HTTP_FLOOD | 97 |
| 6 | DDOS-ICMP_FLOOD | 8,379 |
| 7 | DDOS-ICMP_FRAGMENTATION | 1,410 |
| 8 | DDOS-PSHACK_FLOOD | 7,625 |
| 9 | DDOS-RSTFINFLOOD | 6,322 |
| 10 | DDOS-SLOWLORIS | 70 |
| 11 | DDOS-SYNONYMOUSIP_FLOOD | 5,952 |
| 12 | DDOS-SYN_FLOOD | 8,593 |
| 13 | DDOS-TCP_FLOOD | 7,811 |
| 14 | DDOS-UDP_FLOOD | 8,196 |
| 15 | DDOS-UDP_FRAGMENTATION | 945 |
| 16 | DICTIONARYBRUTEFORCE | 34 |
| 17 | DNS_SPOOFING | 592 |
| 18 | DOS-HTTP_FLOOD | 222 |
| 19 | DOS-SYN_FLOOD | 5,272 |
| 20 | DOS-TCP_FLOOD | 5,733 |
| 21 | DOS-UDP_FLOOD | 8,245 |
| 22 | MIRAI-GREETH_FLOOD | 3,086 |
| 23 | MIRAI-GREIP_FLOOD | 2,420 |
| 24 | MIRAI-UDPPLAIN | 2,850 |
| 25 | MITM-ARPSPOOFING | 1,021 |
| 26 | RECON-HOSTDISCOVERY | 450 |
| 27 | RECON-OSSCAN | 314 |
| 28 | RECON-PINGSWEEP | 9 |
| 29 | RECON-PORTSCAN | 324 |
| 30 | SQLINJECTION | 15 |
| 31 | UPLOADING_ATTACK | 7 |
| 32 | VULNERABILITYSCAN | 1,222 |
| 33 | XSS | 14 |

### Data dictionary

| # | Column | Description |
|--:|---|---|
| 1 | `Header_Length` | Header length of the packet/flow (bytes) (standardised) |
| 2 | `Protocol Type` | IP protocol number (6 = TCP, 17 = UDP, 1 = ICMP, 47 = GRE, 0 = other) (standardised) |
| 3 | `Time_To_Live` | IP Time-To-Live value (standardised) |
| 4 | `Rate` | Packet rate (packets per second) (standardised) |
| 5 | `fin_flag_number` | TCP FIN flag (0/1) (standardised) |
| 6 | `syn_flag_number` | TCP SYN flag (0/1) (standardised) |
| 7 | `rst_flag_number` | TCP RST flag (0/1) (standardised) |
| 8 | `psh_flag_number` | TCP PSH flag (0/1) (standardised) |
| 9 | `ack_flag_number` | TCP ACK flag (0/1) (standardised) |
| 10 | `ece_flag_number` | TCP ECE flag (0/1) (standardised) |
| 11 | `cwr_flag_number` | TCP CWR flag (0/1) (standardised) |
| 12 | `ack_count` | Number of packets with ACK flag in the window (standardised) |
| 13 | `syn_count` | Number of packets with SYN flag in the window (standardised) |
| 14 | `fin_count` | Number of packets with FIN flag in the window (standardised) |
| 15 | `rst_count` | Number of packets with RST flag in the window (standardised) |
| 16 | `HTTP` | HTTP protocol present (0/1) (standardised) |
| 17 | `HTTPS` | HTTPS protocol present (0/1) (standardised) |
| 18 | `DNS` | DNS protocol present (0/1) (standardised) |
| 19 | `Telnet` | Telnet protocol present (0/1) (standardised) |
| 20 | `SMTP` | SMTP protocol present (0/1) (standardised) |
| 21 | `SSH` | SSH protocol present (0/1) (standardised) |
| 22 | `IRC` | IRC protocol present (0/1) (standardised) |
| 23 | `TCP` | TCP protocol present (0/1) (standardised) |
| 24 | `UDP` | UDP protocol present (0/1) (standardised) |
| 25 | `DHCP` | DHCP protocol present (0/1) (standardised) |
| 26 | `ARP` | ARP protocol present (0/1) (standardised) |
| 27 | `ICMP` | ICMP protocol present (0/1) (standardised) |
| 28 | `IGMP` | IGMP protocol present (0/1) (standardised) |
| 29 | `IPv` | IP protocol present (0/1) (standardised) |
| 30 | `LLC` | Logical Link Control present (0/1) (standardised) |
| 31 | `Tot sum` | Sum of packet lengths in the window (standardised) |
| 32 | `Min` | Minimum packet length in the window (standardised) |
| 33 | `Max` | Maximum packet length in the window (standardised) |
| 34 | `AVG` | Average packet length in the window (standardised) |
| 35 | `Std` | Standard deviation of packet lengths in the window (standardised) |
| 36 | `Tot size` | Packet size (standardised) |
| 37 | `IAT` | Inter-arrival time between packets (standardised) |
| 38 | `Number` | Number of packets in the window (standardised) |
| 39 | `Variance` | Variance of packet lengths in the window (standardised) |
| 40 | `bytes_per_packet` | Average bytes per packet *(engineered)* |
| 41 | `rate_log` | Log of `Rate` *(engineered)* |
| 42 | `iat_inv` | Inverse of inter-arrival time (`IAT`) *(engineered)* |
| 43 | `volume_rate_ratio` | Traffic volume relative to packet rate *(engineered)* |
| 44 | `number_rate_ratio` | Packet count relative to packet rate *(engineered)* |
| 45 | `pkt_density` | Packet density (packets relative to inter-arrival time) *(engineered)* |
| 46 | `size_spread` | Spread of packet sizes (`Max` − `Min`) *(engineered)* |
| 47 | `norm_std` | Packet-size standard deviation normalised by the mean *(engineered)* |
| 48 | `total_flags` | Sum of TCP flag indicators *(engineered)* |
| 49 | `flag_entropy` | Entropy of the TCP flag distribution *(engineered)* |
| 50 | `syn_ack_ratio` | SYN to ACK flag ratio *(engineered)* |
| 51 | `rst_ack_ratio` | RST to ACK flag ratio *(engineered)* |
| 52 | `fin_syn_ratio` | FIN to SYN flag ratio *(engineered)* |
| 53 | `aggressive_flags` | Aggressive flag indicator (SYN/RST/FIN combination) *(engineered)* |
| 54 | `pure_syn` | SYN set without ACK *(engineered)* |
| 55 | `unusual_flag_combo` | Unusual TCP flag combination indicator *(engineered)* |
| 56 | `syn_count_flag_agree` | Agreement between SYN flag and SYN count *(engineered)* |
| 57 | `count_syn_ack_ratio` | SYN count to ACK count ratio *(engineered)* |
| 58 | `count_rst_syn_ratio` | RST count to SYN count ratio *(engineered)* |
| 59 | `count_fin_syn_ratio` | FIN count to SYN count ratio *(engineered)* |
| 60 | `total_flag_count` | Sum of ACK, SYN, FIN and RST counts *(engineered)* |
| 61 | `active_protocols` | Number of protocols active in the record *(engineered)* |
| 62 | `single_protocol` | Only one protocol active *(engineered)* |
| 63 | `multi_protocol` | More than one protocol active *(engineered)* |
| 64 | `app_layer_active` | An application-layer protocol is active *(engineered)* |
| 65 | `transport_tcp_only` | Transport layer is TCP only *(engineered)* |
| 66 | `transport_udp_only` | Transport layer is UDP only *(engineered)* |
| 67 | `network_score` | Aggregate network-layer protocol score *(engineered)* |
| 68 | `link_score` | Aggregate link-layer protocol score *(engineered)* |
| 69 | `encrypted_ratio` | Share of encrypted protocols (HTTPS, SSH) *(engineered)* |
| 70 | `plain_ratio` | Share of plain-text protocols (HTTP, Telnet, SMTP…) *(engineered)* |
| 71 | `range_ratio` | Packet-size range relative to the mean *(engineered)* |
| 72 | `cv` | Coefficient of variation of packet size *(engineered)* |
| 73 | `skewness_proxy` | Proxy for the skewness of packet sizes *(engineered)* |
| 74 | `variance_log` | Log of `Variance` *(engineered)* |
| 75 | `std_log` | Log of `Std` *(engineered)* |
| 76 | `flat_traffic` | Flat (near-zero variance) traffic indicator *(engineered)* |
| 77 | `high_variance` | High-variance traffic indicator *(engineered)* |
| 78 | `avg_to_ttl_ratio` | Average packet size relative to TTL *(engineered)* |
| 79 | `hdr_avg_ratio` | Header length relative to average packet size *(engineered)* |
| 80 | `syn_flood_indicator` | SYN-flood pattern indicator *(engineered)* |
| 81 | `ack_flood_indicator` | ACK-flood pattern indicator *(engineered)* |
| 82 | `rst_flood_indicator` | RST-flood pattern indicator *(engineered)* |
| 83 | `count_imbalance` | Imbalance between flag counts *(engineered)* |
| 84 | `zero_ack_with_syn` | SYN present with zero ACK *(engineered)* |
| 85 | `ttl_anomaly` | Anomalous TTL indicator *(engineered)* |
| 86 | `low_ttl` | Low TTL indicator *(engineered)* |
| 87 | `hdr_anomaly` | Anomalous header length indicator *(engineered)* |
| 88 | `protocol_type_rare` | Rare protocol-type indicator *(engineered)* |
| 89 | `label` | **Class id** `0–33`, encoded from the 34 original X-IIoTID classes in alphabetical order (see mapping below). All synthetic/mutated records carry `1` |
| 90 | `binary_label` | **Binary target**: `0` = benign, `1` = attack |
| 91 | `type` | Synthetic/mutated attack family; **empty for original records** |

---

## Data quality notes

- **Standardisation:** features were z-scored, so values are not raw measurements. Synthetic and mutated records contain values outside the typical z-score range (for example `bytes_per_sec` reaches 8,107 in Hybrid TON), so columns do not have exactly zero mean and unit variance over the whole file. Consider clipping or robust scaling for distance-based models.
- **Extreme columns (Hybrid XTON):** `skewness_proxy` spans roughly ±7.8×10⁸; `IPv`, `LLC` and `single_protocol` have rare values up to ±258 because they are almost constant in the original data.
- **`label` in Hybrid XTON:** synthetic/mutated records carry `label = 1`, the BENIGN id. For multi-class work, relabel them using `type`, or train on `binary_label`.
- **`type` in Hybrid XTON:** the 176,470 empty values are original records, not missing data.
- **Do not use `type` or `label` as input features.** They identify the record source and class.
- **Duplicates:** 233 in Hybrid TON, 61 in Hybrid XTON.
- **Missing / infinite values:** none in the feature columns of either hybrid dataset.

## Files

- **Hybrid TON:** `Hybriad TON Dataset.zip` (5 MB) is in this repository. It contains `Hybrid TON Dataset.csv` and a copy of this description file.
- **Hybrid XTON:** `Hybrid.XTON.Dataset.zip` (119 MB) exceeds GitHub's 100 MB file limit, so it is attached to the **v1.0 release**: https://github.com/moeed193-source/IIOT-Intrusion-Detection-datasets/releases/tag/v1.0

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

ht = read_zip_csv("Hybriad TON Dataset.zip")
hx = read_zip_csv("Hybrid.XTON.Dataset.zip")

Xh, yh = hx.drop(columns=["label", "binary_label", "type"]), hx["binary_label"]
```

## Source and citation

- **ToN-IoT:** Moustafa, N. (2021). *A new distributed architecture for evaluating AI-based security systems at the edge: Network TON_IoT datasets.* Sustainable Cities and Society, 72, 102994.
- **X-IIoTID:** Al-Hawawreh, M., Sitnikova, E., & Aboutorab, N. (2022). *X-IIoTID: A connectivity-agnostic and device-agnostic intrusion data set for industrial Internet of Things.* IEEE Internet of Things Journal, 9(5), 3962–3977.
- **Hybrid datasets:** derived from the two datasets above; cite the accompanying paper (add reference here after publication).

## License and usage

Original datasets belong to their respective authors and are redistributed here for **academic and research purposes only**; please cite the original papers and follow their licence terms. The hybrid datasets are released for research use.

## Maintainer

Abdul Moeed
