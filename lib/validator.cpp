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




bool 
InterfaceHandler::checkInterfaceNameValidation (std::string interfaceName)
{
    char ErrBuffer[PCAP_ERRBUF_SIZE];
    pcap_if_t * interfaces;
    bool status = false;

    if(pcap_findalldevs(&interfaces, ErrBuffer) != 0)
    {
        // write errlog
        pcap_freealldevs(interfaces);
        throw std::system_error(1 , std::system_category() , "Error in pcap_findalldevs");
    }


    for (pcap_if_t * interface = interfaces; interface->next != nullptr ; interface = interface->next)
        if (interfaceName == interface->name)
        {
            status = true;
            break;
        }


    pcap_freealldevs(interfaces);

    return status;
}







std::string
InterfaceHandler::returnAutoInterfaceName () 
{
    char ErrBuffer[PCAP_ERRBUF_SIZE];
    pcap_if_t * interfaces;
    std::string choosedInterface;

    if(pcap_findalldevs(&interfaces, ErrBuffer) != 0)
    {
        // write errlog
        pcap_freealldevs(interfaces);
        throw std::system_error(1 , std::system_category() , "Error in pcap_findalldevs");
    }


    for (pcap_if_t * interface = interfaces; interfaces->next != nullptr ; interface = interface->next)
    {
        bool isLoopback = (interface->flags & PCAP_IF_LOOPBACK);
        if (!isLoopback)
        {
            choosedInterface = interface->name;
            break;
        }
    }


    pcap_freealldevs(interfaces);
    return choosedInterface;

}






std::vector<std::string> 
InterfaceHandler::returnAllInterfaceNames ()
{
    std::vector<std::string> interfacesName;

    
    char ErrBuffer[PCAP_ERRBUF_SIZE];
    pcap_if_t * interfaces;
    bool status = false;

    if(pcap_findalldevs(&interfaces, ErrBuffer) != 0)
    {
        // write errlog
        pcap_freealldevs(interfaces);
        throw std::system_error(1 , std::system_category() , "Error in pcap_findalldevs");
    }

    for (pcap_if_t * interface = interfaces; interfaces->next != nullptr ; interface = interface->next)
        interfacesName.push_back(interface->name);

    return interfacesName;
}







