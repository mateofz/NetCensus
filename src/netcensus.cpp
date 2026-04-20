#include <getopt.h>
#include <pcap.h>
#include <iostream>
#include <sys/types.h>
#include <thread>
#include <string>
#include <unistd.h>
#include <signal.h>
#include <netinet/ether.h>
#include <mutex>

#include "header/global.h"
#include "header/validator.h"
#include "header/networkTypes.h"
#include "header/converts.h"
#include "header/arpSpoof.h"
#include "header/colorizer.h"



#define AUTHOR "mateoz"
#define PROGRAM_NAME "netcensus"


void usage (char mod); // show help message
void displayLoop (); // collected data displayer (run as new thread)
void dataCollectorLoop (u_char *, const struct pcap_pkthdr* , const u_char*); // function that called by pcap_loop for analyze packets

std::mutex mtx; // mutex lock is use for devices-vector
ArpSpoofDetector arpd;
int clearScreenTime = 2; // default 2 sec



void 
sigINT_handler (int sig)
{
    if (handler)
        pcap_breakloop(handler);
}





int 
main (int argc , char * argv[]) 
{
    signal (SIGINT , sigINT_handler);

    std::string interface = InterfaceHandler::returnAutoInterfaceName();
    int opt;
    while ((opt = getopt(argc, argv, "vhi:t:")) != -1)
        switch (opt)
        {
            case 'i' : 
                if (InterfaceHandler::checkInterfaceNameValidation(optarg))
                        interface = optarg;
                break;

            case 't' : 
                clearScreenTime = std::stoi(optarg);
                break;


            case 'v' : 
                usage ('v');
                break;

            case 'h' : 
                usage('n');
                break;

            default:
                usage('n');
                break;
        }



    char errBuffer[PCAP_ERRBUF_SIZE];
    handler = pcap_open_live(interface.c_str(), 1024, 1, 1, errBuffer);
    if (handler == nullptr)
    {
        // write to error logs
        std::cerr << "Error in pcap_open_live" << std::endl;
        std::cerr << errBuffer << std::endl;
        exit(1);
    }

    
    std::string filter = "arp";
    struct bpf_program bpf;
    if (pcap_compile(handler, &bpf, filter.c_str(), 0 , PCAP_NETMASK_UNKNOWN) != 0)
    {
        // write to error logs
        std::cerr << "Error in pcap_compile" << std::endl;
        std::cerr << errBuffer << std::endl;
        exit(1);
    }

    if (pcap_setfilter(handler, &bpf) != 0)
    {
        std::cerr << "Error in pcap_setfilter" << std::endl;
        // write to error logs
        std::cerr << errBuffer << std::endl;
        exit(1);
    }


    
    std::thread displayerThread(displayLoop);
    displayerThread.detach();

    pcap_loop(handler, -1, dataCollectorLoop, NULL);
    pcap_close(handler);
        
    return 0;
}






/**
 * @brief collects ARP packet data from packets received by pcap_loop callback
 * 
 * @param uData User-defined data passed to the callback
 * @param header packet header 
 * @param packetRD packet raw data
 *
 * @details 
 * This function capture each received arp packets that filtered by BPF-filter.
 * parse raw packet's data. sepreate Ethernet and ARP headres
 * keep only arp-request and arp-reply source mac's
 *
 * check macs in devices (a vector that keep all devs mac and ip)
 * if mac exists in devices only update the last update time
 * if not exists add device to devices vector
 *
 *
 * @note 
 * ARP request and ARP reply counts are recorded to support ARP spoofing detection.
 *
 * @warning
 * This function assumes that packetRD points to a buffer large enough to contain
 * both an Ethernet header and an ARP header.
 */
void 
dataCollectorLoop (u_char * uData, const struct pcap_pkthdr* header, const u_char* packetRD)
{
    struct ether_header * eHeader = (struct ether_header *)packetRD;
    const struct arp_header * arp = (struct arp_header *)(packetRD + sizeof(struct ether_header));


    
    // collect only arp-request and arp-reply packets and drop other's
    if (ntohs(arp->oper) != 2 && ntohs(arp->oper) != 1)
        return;


     

    std::string mac = macToString(arp->sha);
    std::string ip = ipToString(arp->spa);

    if (ip == "0.0.0.0" || mac == "00:00:00:00:00:00")
        return;



    // exteract mac-address from arp-request and arp-reply source macs 
    if (ntohs(arp->oper) == 1)
        arpd.addArpRequest(ipToString(arp->tpa));
    else
        arpd.addArpReply(mac);

    arpd.detectSpooferByRR();
    arpd.detectSpooferByIncongruity({mac , ip , time(nullptr) , '-'});


    std::lock_guard<std::mutex> lock(mtx);
    for (dev_in_net &dev : devices)
        if (dev.mac == mac && dev.ip == ip)
        {
            dev.time = time(nullptr); ///update time
            return;
        }
        
    
    

    devices.push_back(
    {
        mac , 
        ip , 
        time(nullptr) ,
        'N' // set N for unkown
        });
}








/**
 * @brief Display devices datas
 *
 * @details 
 * Shows the MAC address, IP address, last update time, and status of each
 * device in the terminal
 * - A -> Attacker
 * - N -> Normal
 * - O -> Attacker or Victim
 * - V -> Victim
 */
void 
displayLoop () 
{
    char time_buffer[80];
    struct tm local_time;

    system("clear");
    while (true)
    {
        system("clear");
        std::cout << "    MAC-address   |       IP       |   Lasat Update   " << std::endl;
        std::cout << "------------------------------------------------------" << std::endl;
        for (auto d : devices)
        {
            localtime_r(&d.time, &local_time);
            strftime(time_buffer, sizeof(time_buffer), "%H:%M:%S", &local_time);
            std::cout << d.mac << "     " << d.ip << "     " <<  time_buffer << std::endl;
        }


        std::cout << "------------------------------------------------------" << std::endl;
        std::cout << "    MAC-address   |  A/V Status " << std::endl;
        for (auto d : devices)
        {
            localtime_r(&d.time, &local_time);
            strftime(time_buffer, sizeof(time_buffer), "%H:%M:%S", &local_time);

            if (d.type == 'A')
                std::cout << Colorizer::bRed(d.mac) << "     " << Colorizer::red(std::string(1 , d.type)) << std::endl;
            else if (d.type == 'N')
                std::cout << Colorizer::green(d.mac) << "     " << Colorizer::green(std::string(1 , d.type)) << std::endl;
            else if (d.type == 'O')
                std::cout << Colorizer::red(d.mac) << "     " << Colorizer::red(std::string(1 , d.type)) << std::endl;
        }
        
        sleep(clearScreenTime);
        std::lock_guard<std::mutex> lock(mtx);
    }
}








void 
usage(char mod)
{
    if (mod == 'v')
    {
        std::cout << PROGRAM_NAME << " version 1.0.0" << std::endl;
        std::cout << "Author: " << AUTHOR << std::endl;
        exit(0);
    }
    std::cout << "Usage: " << PROGRAM_NAME << " [options]" << std::endl;
    std::cout << std::endl;
    std::cout << "Options:" << std::endl;
    std::cout << "  -i <interface>   Set network interface manually" << std::endl;
    std::cout << "  -t <seconds>     Set screen refresh interval (default: 2)" << std::endl;
    std::cout << "  -v               Display program version" << std::endl;
    std::cout << "  -h               Display this help message" << std::endl;
    std::cout << std::endl;
    std::cout << "Examples:" << std::endl;
    std::cout << "  sudo ./" << PROGRAM_NAME << std::endl;
    std::cout << "  sudo ./" << PROGRAM_NAME << " -i eth0" << std::endl;
    std::cout << "  sudo ./" << PROGRAM_NAME << " -i wlan0 -t 3" << std::endl;
    std::cout << "  ./" << PROGRAM_NAME << " -v" << std::endl;
    std::cout << std::endl;
    std::cout << "Description:" << std::endl;
    std::cout << "  " << PROGRAM_NAME << " passively monitors ARP traffic to count active" << std::endl;
    std::cout << "  devices on the local network and detect possible ARP spoofing attacks." << std::endl;
    std::cout << std::endl;
    std::cout << "Note:" << std::endl;
    std::cout << "  Root privileges may be required for packet capture." << std::endl;
exit(0);
}
