# Network Packet Sniffer & Threat Detection System

## Project Overview

The **Network Packet Sniffer & Threat Detection System** is a Python-based cybersecurity project designed to capture, inspect, and analyze network traffic to identify patterns associated with common network-level attacks.

The project explores how network traffic can be monitored and analyzed to detect suspicious activity. Using Python and low-level packet inspection techniques, the application captures network packets, extracts relevant information, and applies detection logic to identify potential security threats.

The system focuses on identifying network anomalies and suspicious traffic patterns associated with attacks such as:

- **SYN Flood Attacks:** Detecting unusually high volumes of TCP SYN packets that may indicate an attempt to overwhelm a target system.
- **ARP Spoofing:** Identifying potentially suspicious ARP activity that could indicate attempts to impersonate devices on a local network.
- **DNS Spoofing:** Examining DNS traffic for inconsistencies that may indicate manipulated or suspicious DNS responses.

The overall goal is to develop a foundational understanding of network security monitoring while building a custom tool capable of analyzing traffic and identifying potential threats.

## Project Objectives

This project focuses on developing practical cybersecurity and networking skills through hands-on implementation.

Key objectives include:

- Understanding how network packets are captured and analyzed.
- Developing a packet sniffer using Python.
- Extracting relevant information from captured network packets.
- Implementing traffic filtering and protocol decoding.
- Analyzing TCP, ARP, and DNS traffic.
- Developing signature-based detection mechanisms for suspicious network activity.
- Identifying potential network-level attacks and anomalies.
- Logging suspicious activity for further investigation.
- Exploring real-time security alerts and notifications.

## Planned Features

| Feature | Description |
|---|---|
| Packet Capture | Capture network packets for inspection and analysis. |
| Protocol Identification | Identify network protocols, including TCP, UDP, ARP, and DNS. |
| Packet Analysis | Extract source IPs, destination IPs, ports, and protocol information. |
| SYN Flood Detection | Identify potentially abnormal TCP SYN packet activity. |
| ARP Spoofing Detection | Monitor ARP traffic for suspicious IP-to-MAC address associations. |
| DNS Spoofing Detection | Analyze DNS responses for potentially suspicious behavior. |
| Traffic Filtering | Filter captured packets based on protocol and other criteria. |
| Activity Logging | Record suspicious traffic and detection events. |
| Security Alerts | Generate notifications when suspicious network activity is detected. |

## Technologies & Tools

- **Python** – Primary programming language.
- **Scapy** – Network packet capture, manipulation, and analysis.
- **Socket Programming** – Low-level network communication and packet handling.
- **Pytest** – Automated testing and validation.
- **Git & GitHub** – Version control and project management.
- **Wireshark** - GUI-based packet inspection

## Learning Outcomes

Through this project, I aim to develop a stronger understanding of:

- Network protocols and TCP/IP communication.
- Packet-level inspection and network traffic analysis.
- Common network-based attack techniques.
- Signature-based threat detection.
- Network monitoring and anomaly identification.
- Python-based cybersecurity tool development.
- Security event logging and incident investigation.

## Project Scope

This project is intended as an educational cybersecurity tool for understanding network traffic analysis and identifying suspicious activity.

Detection mechanisms are based on observable packet characteristics and traffic patterns. Alerts indicate potentially suspicious behavior and do not independently confirm that an attack has occurred.

The project is designed to provide practical experience with network-level threat detection while reinforcing foundational cybersecurity concepts.

## Ethical Considerations

Packet capture and network monitoring should only be performed on networks and devices for which proper authorization has been obtained.

This project is intended for educational purposes, authorized security testing, and controlled laboratory environments.

## Project Status

**In Development**

Features and detection mechanisms will be implemented, tested, and expanded as development progresses.
