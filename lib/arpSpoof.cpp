#include "../header/arpSpoof.h"
#include "../header/global.h"
#include "../header/networkTypes.h"
#include <vector>

void ArpSpoofDetector::addArpRequest (std::string ip)
{
    std::vector<std::string> tmpMac;
    for (auto &a : devices)
        if (a.ip == ip)
            tmpMac.push_back(a.mac);
    


    for (auto &aSList : arpStateList)
        for (auto &tMac : tmpMac)
            if (aSList.mac == tMac)
                aSList.arpRequest++;
}


void ArpSpoofDetector::addArpReply (std::string mac)
{
    for (auto &d : arpStateList)
        if (mac == d.mac)
        {
            d.arpReply++; 
            return;
        }
    arpStateList.push_back({mac , 0 , 1});
}

void ArpSpoofDetector::detectSpooferByIncongruity (struct dev_in_net dev)
{
    for (auto &d : devices)
        if ((d.mac == dev.mac && d.ip != dev.ip) || (d.ip == dev.ip && d.mac != dev.mac))
        {
            if (d.type == 'A' && dev.type != 'A')
                dev.type = 'V';
            else if (dev.type == 'A' && d.type != 'A')
                d.type = 'V';
        }
}

void ArpSpoofDetector::detectSpooferByRR ()
{
    for (auto d : arpStateList)
        if (d.arpRequest + 6 < d.arpReply)
            for (auto &i : devices)
                if (d.mac == i.mac)
                    i.type = 'A';
}

