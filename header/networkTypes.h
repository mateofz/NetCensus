#ifndef NETWEORK_TYPES_H 
#define NETWEORK_TYPES_H


#include <cstdint>
#include <string>
#include <time.h>
#include <vector>


struct arp_header {
    uint16_t htype; // Hardware type
    uint16_t ptype; // Protocol type
    uint8_t  hlen;  // Hardware address length
    uint8_t  plen;  // Protocol address length
    uint16_t oper;  // Operation code
    uint8_t  sha[6]; // Sender MAC
    uint8_t  spa[4]; // Sender IP
    uint8_t  tha[6]; // Target MAC
    uint8_t  tpa[4]; // Target IP
};




struct dev_in_net
{
    std::string mac; // mac address
    std::string ip; // ip address
    time_t time; // last update time (unix time)
    char type; // type is (N -> unkown , A -> attacker , O -> attacker or victim , V -> victim)
};




struct arpState
{
    std::string mac;
    unsigned long int arpRequest; // counter of arp requests
    unsigned long int arpReply; // counter of arp reply
};

#endif
