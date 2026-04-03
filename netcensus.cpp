#include <csignal>
#include <getopt.h>
#include <pcap.h>
#include <iostream>
#include <sys/types.h>
#include <thread>
#include <string>
#include <unistd.h>
#include <signal.h>

#include "header/global.h"
#include "header/validator.h"



#define AUTHOR "mateoz"
#define PROGRAM_NAME "netcensus"


void usage (char mod); // show help message
void displayLoop (); // collected data displayer (run as new thread)
void dataCollectorLoop (u_char *, const struct pcap_pkthdr* , const u_char*); // function that called by pcap_loop for analyze packets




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




    handler = pcap_open_live(interface.c_str(), 1024, 1, 0, errBuffer);
    if (handler == nullptr)
    {
        // write to error logs
        std::cerr << "Error in pcap_open_live" << std::endl;
        std::cerr << errBuffer << std::endl;
        exit(1);
    }



    pcap_loop(handler, -1, dataCollectorLoop, NULL);
    pcap_close(handler);
        
    return 0;
}





/*
 */
void 
dataCollectorLoop (u_char * uData, const struct pcap_pkthdr* header, const u_char* packetRD)
{
}




void usage (char mod)
{
    exit(1);
}




