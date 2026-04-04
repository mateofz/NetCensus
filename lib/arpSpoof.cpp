#include <string>


#include "../header/global.h"

class ArpSpoofDetector 
{
private:
    std::string rMac;
    std::string rIp;

public : 
    ArpSpoofDetector (std::string mac , std::string ip)
    {
        rMac = mac;
        rIp = ip;
    }





    void detectSpoofer ()
    {
        for (auto &d : devices)
        {
            if (rMac != d.mac && rIp == d.ip)
            {
                bool exists = false;
                for (auto &s : d.spoof)
                {
                    if (s.mac == rMac)
                    {
                        exists = true;
                        break;
                    }
                }
                if (!exists)
                d.spoof.push_back({rMac, time(nullptr)});
            }
        }
    }
};
