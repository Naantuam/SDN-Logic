# SDN Security & Automation: POX & Mininet

This repository showcases Software-Defined Networking (SDN) solutions developed for network security and automated validation. It features custom POX controllers that implement firewall logic and layer-2 learning.

## 🛠️ Components
- **L2 Firewall (`l2_firewall.py`):** A custom POX component that enforces network security policies at the data link layer.
- **L2 Learning (`L2_Learning.py`):** Efficient switch logic for handling dynamic network topologies.
- **Automated Grading/Validation:** Scripts designed to programmatically verify network configurations and connectivity in Mininet simulations.

## 🌐 Skills Demonstrated
- **SDN Architecture:** Decoupling the control plane from the data plane.
- **Python-Based Network Programming:** Deep packet inspection and event-driven packet handling.
- **Virtual Network Orchestration:** Simulating complex enterprise topologies using Mininet.

## 🚀 How it Works
1.  **Topology Creation:** Mininet is used to spawn hosts and Open vSwitches.
2.  **Controller Logic:** The POX controller (`pox.py`) listens for `PacketIn` events and pushes flow rules to switches based on the firewall policy.
3.  **Security Enforcement:** Traffic between unauthorized hosts is dropped at the switch level, reducing CPU overhead on the controller.
