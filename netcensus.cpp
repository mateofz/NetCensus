#include <pcap.h>
#include <iostream>
#include <pcap/pcap.h>
#include <sys/types.h>
#include <thread>


#include "header/global.h"



#define AUTHOR "mateoz"
#define PROGRAM_NAME "netcensus"


void usage (); // show help message
void displayLoop (); // collected data displayer (run as new thread)
void dataCollectorLoop (u_char *, const struct pcap_pkthdr* , const u_char*); // function that called by pcap_loop for analyze packets





int 
main (int argc , char * argv[]) 
{

    return 0;
}
