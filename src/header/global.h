#ifndef GLOBAL_DEFINES_H
#define GLOBAL_DEFINES_H

#include <pcap.h>
#include <vector>
#include "networkTypes.h"

extern pcap_t * handler;
extern std::vector<struct dev_in_net> devices; 



#endif
