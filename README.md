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






<br><br>

## Requirements
- Linux
- G++
- libpcap
- Make
- Root privileges (recommended for packet capture)

### Install Requirements


RHEL And Fedora
```bash
sudo dnf install libpcap-devel g++ make 
```

Debian And Ubuntu
```bash
sudo apt install libpcap-dev g++ make
```

Arch
```bash
sudo pacman -S libpcap g++ make
```






<br><br>

## Quick Start
Run with default interface detection:
```bash
sudo ./netcensus
```

<br><br>





## Usage

```bash
./netcensus [options]
```

### Examples
```bash
./netcensus -i  eth0 # set interface manually
./netcensus -v       # display version 
./netcensus -h       # display help message
```

<br><br>








## Installation
```bash
git clone git@hamgit.ir:mateo/netcensus.git
cd netcensus
make
```




<br><br><br>

## Sample output
```text
    MAC-address   |       IP       |   Lasat Update   
------------------------------------------------------
8a:11:c2:60:d6:20     192.168.0.133     11:22:08
00:31:9d:19:29:95     192.168.0.1     11:22:08
------------------------------------------------------
    MAC-address   |  A/V Status 
8a:11:c2:60:d6:20     N
00:31:9d:19:29:95     N

```


<br><br><br>


## License
This project is licensed under GPL-3.0