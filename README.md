# **NetCensus**
NetCensus is a passive network analysis tool that:

Counts devices on a local network using ARP (Address Resolution Protocol)
Detects ARP poisoning attacks
Identifies both the victim and the spoofer

## Device Counting

NetCensus passively monitors ARP traffic and:

    Captures ARP requests and ARP replies
    Extracts source MAC addresses
    Identifies active devices based on unique MAC/IP mappings

## ARP Poisoning Detection

NetCensus detects ARP poisoning using two techniques:

    MAC/IP Inconsistency Detection
        When two different MAC addresses claim the same IP address
        Or when a single MAC address claims multiple IP addresses unexpectedly
    ARP Reply Anomaly Detection
        When the number of ARP replies for an IP is significantly higher than the number of ARP requests