#ifndef ARP_SPOOF_H
#define ARP_SPOOF_H


#include <string>
#include <vector>

class ArpSpoofDetector 
{
private:
    std::vector<struct arpState> arpStateList;


public : 
    void addArpRequest (std::string mac);
    void addArpReply (std::string mac);
    void detectSpooferByIncongruity (struct dev_in_net dev);
    void detectSpooferByRR ();
};

#endif
