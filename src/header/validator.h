#ifndef VALIDATOR_H
#define VALIDATOR_H


#include <pcap.h>
#include <string>
#include <system_error>
#include <vector>

class InterfaceHandler 
{
public: 
    static bool checkInterfaceNameValidation (std::string interfaceName);
    static std::string returnAutoInterfaceName ();
    static std::vector<std::string> returnAllInterfaceNames ();
};


#endif
