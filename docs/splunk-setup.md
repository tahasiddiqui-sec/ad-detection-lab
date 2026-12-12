# Splunk setup

- VM: Ubuntu Server 24.04.5, 4 GB RAM, 2 CPU, 40 GB disk, VMware NAT
- Static IP: 192.168.255.30
- Splunk Enterprise 10.6.2.5 (.deb), SHA512 matched the published checksum
- Runs as the splunk user
- Web UI: port 8000
- Receiving port: 9997
- Indexes: wineventlog, sysmon
- Status: receiving from DC01 and CLIENT01 (see forwarder-setup.md)

## Troubleshooting
- VMs lost the NAT gateway and DNS: restarting VMware NAT Service on the host fixed it.
- DC01 time source set to time.windows.com and verified with w32tm.
