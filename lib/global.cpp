#include <pcap.h>
#include <vector>
#include "../header/global.h"

pcap_t* handler = nullptr;
std::vector<struct dev_in_net> devices;

