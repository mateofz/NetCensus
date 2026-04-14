#include <csignal>
#include <cstdlib>
#include <ctime>
#include <getopt.h>
#include <netinet/in.h>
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

std::mutex mtx;
ArpSpoofDetector arpd;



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

    char errBuffer[PCAP_ERRBUF_SIZE];

    std::string interface = InterfaceHandler::returnAutoInterfaceName();
    int opt;
    while ((opt = getopt(argc, argv, "vhi:")) != -1)
    {
        switch (opt)
        {
            case 'i' : 
                if (InterfaceHandler::checkInterfaceNameValidation(optarg))
                        interface = optarg;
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
    }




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


    
    std::thread t(displayLoop);
    t.detach();

    pcap_loop(handler, -1, dataCollectorLoop, NULL);
    pcap_close(handler);
        
    return 0;
}





/*
 */
void 
dataCollectorLoop (u_char * uData, const struct pcap_pkthdr* header, const u_char* packetRD)
{
    struct ether_header * eHeader = (struct ether_header *)packetRD;
    const struct arp_header * arp = (struct arp_header *)(packetRD + sizeof(struct ether_header));


    
    if (ntohs(arp->oper) != 2 && ntohs(arp->oper) != 1)
        return;


     

    std::string mac = macToString(arp->sha);
    std::string ip = ipToString(arp->spa);

    if (ip == "0.0.0.0" || mac == "00:00:00:00:00:00")
        return;



    if (ntohs(arp->oper) == 1)
        arpd.addArpRequest(ipToString(arp->tpa));
    else
        arpd.addArpReply(mac);

    arpd.detectSpooferByRR();
    arpd.detectSpooferByIncongruity({mac , ip , time(nullptr) , '-'});


    std::lock_guard<std::mutex> lock(mtx);
    for (dev_in_net &d : devices)
        if (d.mac == mac && d.ip == ip)
        {
            d.time = time(nullptr);
            //update time
            return;
        }
        
    

    
    

    struct dev_in_net tmp
    {
        mac , 
        ip , 
        time(nullptr) ,
        'N'
    };
    devices.push_back(tmp);
}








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
        
        sleep(2);
        std::lock_guard<std::mutex> lock(mtx);
    }
}







void usage (char mod)
{
    exit(1);
}




